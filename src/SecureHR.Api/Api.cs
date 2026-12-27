using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.EntityFrameworkCore;
using SecureHR.Core;

namespace SecureHR.Api;

public static class Api
{
    public static readonly AuthorizationPolicy RequireScope = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .RequireAssertion(ctx => ctx.User.FindFirst("scp")?.Value.Split(' ').Contains(Scopes.Access) == true)
        .Build();

    private const string CallerKey = "securehr.caller";

    /// <summary>Who is calling: the token's sign-in name, matched to an employee, plus the token's app roles.
    /// Roles come only from the token; nothing in the request body can add one.</summary>
    private static async Task<Caller?> ResolveAsync(HttpContext http, HrDb db)
    {
        var upn = http.User.FindFirstValue("preferred_username") ?? http.User.FindFirstValue("upn") ?? "";
        var employee = await db.Employees.AsNoTracking().FirstOrDefaultAsync(e => e.Upn.ToLower() == upn.ToLower());
        if (employee is null) return null;
        var roles = http.User.FindAll("roles").Select(c => c.Value).Where(Core.Roles.All.Contains).ToHashSet();
        return new Caller(employee.Id, employee.Upn, employee.Name, roles);
    }

    private static Caller Who(this HttpContext http) => (Caller)http.Items[CallerKey]!;

    private static IResult Denied(Decision d) =>
        Results.Problem(statusCode: 403, title: "Access denied", detail: d.Reason);

    public static void MapHrApi(this WebApplication app)
    {
        var api = app.MapGroup("/api").AddEndpointFilter(async (ctx, next) =>
        {
            var db = ctx.HttpContext.RequestServices.GetRequiredService<HrDb>();
            var caller = await ResolveAsync(ctx.HttpContext, db);
            if (caller is null)
                return Results.Problem(statusCode: 403, title: "Not in the HR system",
                    detail: "You're signed in, but there's no employee record for your account.");
            if (caller.Roles.Count == 0)
                return Results.Problem(statusCode: 403, title: "No role assigned",
                    detail: "Ask IT to assign you an app role in Entra ID.");
            ctx.HttpContext.Items[CallerKey] = caller;
            return await next(ctx);
        });

        api.MapGet("/me", async (HttpContext http, HrDb db) =>
        {
            var c = http.Who();
            var claims = http.User.Claims
                .Where(x => x.Type is "aud" or "iss" or "scp" or "roles" or "preferred_username" or "name" or "tid" or "exp")
                .Select(x => new KeyValuePair<string, string>(x.Type, x.Type == "exp"
                    ? DateTimeOffset.FromUnixTimeSeconds(long.Parse(x.Value)).ToString("u") : x.Value))
                .ToList();
            return Results.Ok(new Me(await ProfileAsync(db, c.EmployeeId), [.. c.Roles], claims));
        });

        api.MapGet("/employees", async (HttpContext http, HrDb db, AccessPolicy policy) =>
        {
            var d = policy.ViewDirectory(http.Who());
            if (!d.Allowed) return Denied(d);
            var list = await db.Employees.AsNoTracking().OrderBy(e => e.Name)
                .Select(e => new DirectoryEntry(e.Id, e.Name, e.Title, e.Department, e.Location, e.ManagerId)).ToListAsync();
            return Results.Ok(list);
        });

        api.MapGet("/employees/{id:int}", async (int id, HttpContext http, HrDb db, AccessPolicy policy, AuditLog audit) =>
        {
            var c = http.Who();
            if (!await db.Employees.AnyAsync(e => e.Id == id)) return Results.NotFound();
            var d = policy.ViewProfile(c, id);
            if (!d.Allowed) { await audit.WriteAsync(c, "ViewProfile", id, d); return Denied(d); }
            return Results.Ok(await ProfileAsync(db, id));
        });

        // Episode 10: the only place a salary is ever decrypted. Allowed or not, it's audited.
        api.MapGet("/employees/{id:int}/pay", async (int id, HttpContext http, HrDb db, AccessPolicy policy, AuditLog audit, FieldProtector protector) =>
        {
            var c = http.Who();
            var d = policy.ViewSensitive(c, id);
            await audit.WriteAsync(c, "ViewPay", id, d);
            if (!d.Allowed) return Denied(d);
            var row = await db.Sensitive.AsNoTracking().FirstOrDefaultAsync(s => s.EmployeeId == id);
            if (row is null) return Results.NotFound();
            var pay = await protector.UnprotectAsync(row);
            return Results.Ok(new PayView(id, pay.AnnualSalary, pay.BankAccount, pay.Pan, row.KeyId));
        });

        api.MapGet("/team", async (HttpContext http, HrDb db, AccessPolicy policy) =>
        {
            var c = http.Who();
            var d = policy.ViewTeam(c);
            if (!d.Allowed) return Denied(d);
            var all = await db.Employees.AsNoTracking().ToListAsync();
            var team = all.Where(e => policy.Manages(c.EmployeeId, e.Id)).OrderBy(e => e.ManagerId != c.EmployeeId).ThenBy(e => e.Name)
                .Select(e => new DirectoryEntry(e.Id, e.Name, e.Title, e.Department, e.Location, e.ManagerId)).ToList();
            return Results.Ok(team);
        });

        api.MapGet("/leave", async (HttpContext http, HrDb db, AccessPolicy policy) =>
        {
            var c = http.Who();
            var names = await db.Employees.AsNoTracking().ToDictionaryAsync(e => e.Id, e => e.Name);
            var rows = await db.Leave.AsNoTracking().ToListAsync();
            var visible = rows.Where(r => policy.ViewLeave(c, r.EmployeeId).Allowed)
                .OrderBy(r => r.Status != LeaveStatus.Pending).ThenByDescending(r => r.RequestedAt)
                .Select(r => new LeaveView(r.Id, r.EmployeeId, names[r.EmployeeId], r.From, r.To, r.To.DayNumber - r.From.DayNumber + 1,
                    r.Type, r.Reason, r.Status.ToString(), r.DecidedById is int by ? names[by] : null,
                    r.Status == LeaveStatus.Pending && policy.DecideLeave(c, r.EmployeeId).Allowed))
                .ToList();
            return Results.Ok(visible);
        });

        api.MapPost("/leave", async (NewLeave req, HttpContext http, HrDb db) =>
        {
            var c = http.Who();
            var errors = new Dictionary<string, string[]>();
            if (req.To < req.From) errors["to"] = ["The last day can't be before the first day."];
            if (req.From < DateOnly.FromDateTime(DateTime.UtcNow).AddDays(-30)) errors["from"] = ["Too far in the past."];
            if (req.To.DayNumber - req.From.DayNumber > 30) errors["to"] = ["Requests are limited to 30 days."];
            if (req.Type is not ("Earned" or "Casual" or "Sick")) errors["type"] = ["Choose Earned, Casual or Sick."];
            if ((req.Reason ?? "").Length > 300) errors["reason"] = ["Keep the reason under 300 characters."];
            if (errors.Count > 0) return Results.ValidationProblem(errors);
            // EmployeeId comes from the token, never from the request: you can only ask leave for yourself.
            var row = new LeaveRequest { EmployeeId = c.EmployeeId, From = req.From, To = req.To, Type = req.Type, Reason = req.Reason ?? "", Status = LeaveStatus.Pending, RequestedAt = DateTimeOffset.UtcNow };
            db.Leave.Add(row);
            await db.SaveChangesAsync();
            return Results.Created($"/api/leave/{row.Id}", new { row.Id });
        });

        api.MapPost("/leave/{id:int}/decision", async (int id, LeaveDecision body, HttpContext http, HrDb db, AccessPolicy policy, AuditLog audit) =>
        {
            var c = http.Who();
            var row = await db.Leave.FirstOrDefaultAsync(r => r.Id == id);
            if (row is null) return Results.NotFound();
            var d = policy.DecideLeave(c, row.EmployeeId);
            await audit.WriteAsync(c, body.Approve ? "ApproveLeave" : "RejectLeave", row.EmployeeId, d, $"request {id}");
            if (!d.Allowed) return Denied(d);
            if (row.Status != LeaveStatus.Pending) return Results.Conflict(new { detail = "Already decided." });
            row.Status = body.Approve ? LeaveStatus.Approved : LeaveStatus.Rejected;
            row.DecidedById = c.EmployeeId;
            await db.SaveChangesAsync();
            return Results.NoContent();
        });

        api.MapGet("/employees/{id:int}/documents", async (int id, HttpContext http, HrDb db, AccessPolicy policy) =>
        {
            var d = policy.ViewDocument(http.Who(), id);
            if (!d.Allowed) return Denied(d);
            var docs = await db.Documents.AsNoTracking().Where(x => x.EmployeeId == id).ToListAsync();
            return Results.Ok(docs.OrderByDescending(x => x.UploadedAt)
                .Select(x => new DocumentView(x.Id, x.EmployeeId, x.FileName, x.Category, x.Size, x.UploadedAt)));
        });

        // Episode 11: the file never has a public URL. We check the caller, audit it, then stream it through.
        api.MapGet("/documents/{id:int}/content", async (int id, HttpContext http, HrDb db, AccessPolicy policy, AuditLog audit, IDocumentStore store) =>
        {
            var c = http.Who();
            var doc = await db.Documents.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id);
            if (doc is null) return Results.NotFound();
            var d = policy.ViewDocument(c, doc.EmployeeId);
            await audit.WriteAsync(c, "OpenDocument", doc.EmployeeId, d, doc.FileName);
            if (!d.Allowed) return Denied(d);
            var stream = await store.OpenReadAsync(doc.BlobName);
            return stream is null ? Results.NotFound()
                : Results.File(stream, ContentTypeFor(doc.FileName), doc.FileName);
        });

        api.MapPost("/employees/{id:int}/documents", async (int id, IFormFile file, [Microsoft.AspNetCore.Mvc.FromForm] string category,
            HttpContext http, HrDb db, AccessPolicy policy, AuditLog audit, IDocumentStore store) =>
        {
            var c = http.Who();
            var d = policy.UploadDocument(c, id);
            if (!d.Allowed) { await audit.WriteAsync(c, "UploadDocument", id, d); return Denied(d); }
            if (file.Length is 0 or > UploadRules.MaxBytes)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["file"] = ["Files must be between 1 byte and 5 MB."] });
            var head = new byte[8];
            await using (var peek = file.OpenReadStream()) _ = await peek.ReadAsync(head);
            var type = UploadRules.Sniff(head);
            if (type is null)
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["file"] = ["Only PDF, PNG and JPEG files, checked by their content."] });
            var ext = type switch { "application/pdf" => ".pdf", "image/png" => ".png", _ => ".jpg" };
            var blob = $"{Guid.NewGuid():N}{ext}";                       // our name, never the user's
            await using (var s = file.OpenReadStream()) await store.SaveAsync(blob, s, type);
            var safeName = string.Concat(Path.GetFileNameWithoutExtension(file.FileName).Where(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' or ' ')).Trim();
            var doc = new HrDocument { EmployeeId = id, FileName = (safeName.Length > 0 ? safeName[..Math.Min(60, safeName.Length)] : "document") + ext,
                Category = string.IsNullOrWhiteSpace(category) ? "Other" : category.Trim()[..Math.Min(40, category.Trim().Length)],
                BlobName = blob, Size = file.Length, UploadedAt = DateTimeOffset.UtcNow };
            db.Documents.Add(doc);
            await db.SaveChangesAsync();
            await audit.WriteAsync(c, "UploadDocument", id, d, doc.FileName);
            return Results.Created($"/api/documents/{doc.Id}/content", new DocumentView(doc.Id, id, doc.FileName, doc.Category, doc.Size, doc.UploadedAt));
        }).DisableAntiforgery();   // bearer-token API: no cookies, so no CSRF

        api.MapGet("/audit", async (HttpContext http, AccessPolicy policy, AuditLog audit, int? take) =>
        {
            var d = policy.ViewAudit(http.Who());
            if (!d.Allowed) return Denied(d);
            return Results.Ok(await audit.RecentAsync(Math.Clamp(take ?? 50, 1, 500)));
        });

        // Episode 9: the one real secret. Payroll files are signed so the payroll provider can check they came
        // from us, untouched. The signing secret comes from configuration: a Key Vault reference in Azure.
        api.MapGet("/payroll/export", async (HttpContext http, HrDb db, AccessPolicy policy, AuditLog audit, FieldProtector protector, IConfiguration config) =>
        {
            var c = http.Who();
            var d = policy.ExportPayroll(c);
            await audit.WriteAsync(c, "ExportPayroll", null, d);
            if (!d.Allowed) return Denied(d);
            var csv = new System.Text.StringBuilder("employee_id,name,monthly_gross_inr,bank_account\n");
            var names = await db.Employees.AsNoTracking().ToDictionaryAsync(e => e.Id, e => e.Name);
            foreach (var row in await db.Sensitive.AsNoTracking().OrderBy(r => r.EmployeeId).ToListAsync())
            {
                var pay = await protector.UnprotectAsync(row);
                csv.Append($"{row.EmployeeId},{names[row.EmployeeId]},{pay.AnnualSalary / 12},{pay.BankAccount}\n");
            }
            var bytes = System.Text.Encoding.UTF8.GetBytes(csv.ToString());
            var secret = config["Payroll:WebhookSecret"] ?? throw new InvalidOperationException("Payroll:WebhookSecret is not configured.");
            var sig = Convert.ToHexStringLower(System.Security.Cryptography.HMACSHA256.HashData(System.Text.Encoding.UTF8.GetBytes(secret), bytes));
            http.Response.Headers["X-SecureHR-Signature"] = "sha256=" + sig;
            return Results.File(bytes, "text/csv", $"payroll-{DateTime.UtcNow:yyyy-MM}.csv");
        });

        api.MapGet("/admin/keys", async (HttpContext http, HrDb db, AccessPolicy policy, IKeyWrapper keys) =>
        {
            var d = policy.RotateKeys(http.Who());
            if (!d.Allowed) return Denied(d);
            var perKey = await db.Sensitive.AsNoTracking().GroupBy(s => s.KeyId).Select(g => new { g.Key, Count = g.Count() }).ToListAsync();
            return Results.Ok(new KeyStatus(await keys.CurrentKeyIdAsync(), perKey.ToDictionary(x => x.Key, x => x.Count)));
        });

        // Episode 10: rotate the key-encryption key, then rewrap every row's data key. No salary is re-encrypted.
        api.MapPost("/admin/keys/rotate", async (HttpContext http, HrDb db, AccessPolicy policy, AuditLog audit, IKeyWrapper keys, FieldProtector protector) =>
        {
            var c = http.Who();
            var d = policy.RotateKeys(c);
            await audit.WriteAsync(c, "RotateKey", null, d);
            if (!d.Allowed) return Denied(d);
            var old = await keys.CurrentKeyIdAsync();
            var fresh = await keys.RotateAsync();
            var n = 0;
            foreach (var row in await db.Sensitive.ToListAsync())
                if (await protector.RewrapAsync(row, fresh)) n++;
            await db.SaveChangesAsync();
            return Results.Ok(new RotateResult(old, fresh, n));
        });
    }

    private static string ContentTypeFor(string fileName) => Path.GetExtension(fileName).ToLowerInvariant() switch
    {
        ".pdf" => "application/pdf", ".png" => "image/png", ".jpg" or ".jpeg" => "image/jpeg", _ => "application/octet-stream",
    };

    private static async Task<Profile> ProfileAsync(HrDb db, int id)
    {
        var e = await db.Employees.AsNoTracking().FirstAsync(x => x.Id == id);
        var manager = e.ManagerId is int m ? await db.Employees.AsNoTracking().Where(x => x.Id == m).Select(x => x.Name).FirstOrDefaultAsync() : null;
        var reports = await db.Employees.CountAsync(x => x.ManagerId == id);
        return new Profile(e.Id, e.Name, e.Upn, e.Title, e.Department, e.Location, e.JoinedOn, e.ManagerId, manager, reports);
    }
}
