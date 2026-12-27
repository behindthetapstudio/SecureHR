using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using SecureHR.Core;

namespace SecureHR.Tests;

public class AccessTests
{
    // Kavya(1) → Rohan(2) → Sneha(3), Vikram(4), Lakshmi(9);  Kavya → Ananya(5), Farhan(6) → Deepa(7)
    private static readonly AccessPolicy Policy = new(Seed.People.ToDictionary(p => p.Id, p => p.ManagerId));
    private static Caller As(int id) { var p = Seed.People.First(x => x.Id == id); return new(id, p.Alias, p.Name, p.Roles.ToHashSet()); }

    [Fact]
    public void Pay_is_for_the_person_and_HR_only()
    {
        Assert.True(Policy.ViewSensitive(As(3), 3).Allowed);    // Sneha, her own
        Assert.True(Policy.ViewSensitive(As(5), 3).Allowed);    // Ananya, HR
        Assert.False(Policy.ViewSensitive(As(4), 3).Allowed);   // Vikram, a colleague
        Assert.False(Policy.ViewSensitive(As(2), 3).Allowed);   // Rohan, her manager
        Assert.False(Policy.ViewSensitive(As(9), 3).Allowed);   // Lakshmi, IT admin
    }

    [Fact]
    public void Managers_reach_their_whole_line_and_nobody_else()
    {
        Assert.True(Policy.Manages(1, 7));                        // Kavya → Farhan → Deepa
        Assert.True(Policy.ViewProfile(As(2), 3).Allowed);        // Rohan sees Sneha
        Assert.False(Policy.ViewProfile(As(2), 7).Allowed);       // but not Deepa, in the workshop
        Assert.False(Policy.ViewProfile(As(3), 4).Allowed);       // Sneha can't open Vikram's record
        Assert.True(Policy.ViewProfile(As(9), 3).Allowed);        // IT can open it for support...
        Assert.False(Policy.ViewSensitive(As(9), 3).Allowed);     // ...but still never the pay
    }

    [Fact]
    public void Nobody_approves_their_own_leave()
    {
        Assert.False(Policy.DecideLeave(As(2), 2).Allowed);
        Assert.True(Policy.DecideLeave(As(2), 4).Allowed);
        Assert.False(Policy.DecideLeave(As(6), 4).Allowed);       // another department's manager
    }
}

public class SchemaTests
{
    [Fact] // Found in episode 17: seed data inserts HR's own employee ids, which an IDENTITY column refuses.
    public void Azure_SQL_schema_has_no_identity_on_employee_ids()
    {
        var options = new Microsoft.EntityFrameworkCore.DbContextOptionsBuilder<HrDb>()
            .UseSqlServer("Server=unused;Database=hr").Options;
        using var db = new HrDb(options);
        var sql = Microsoft.EntityFrameworkCore.RelationalDatabaseFacadeExtensions.GenerateCreateScript(db.Database);
        string Table(string name) => sql[sql.IndexOf($"CREATE TABLE [{name}]")..][..sql[sql.IndexOf($"CREATE TABLE [{name}]")..].IndexOf(");")];
        Assert.DoesNotContain("IDENTITY", Table("Employees"));
        Assert.DoesNotContain("IDENTITY", Table("Sensitive"));
        Assert.Contains("IDENTITY", Table("Leave"));   // generated ids are still fine where nobody supplies one
    }
}

public class CryptoTests
{
    private static FieldProtector NewProtector(out LocalKeyWrapper wrapper)
    {
        wrapper = new LocalKeyWrapper(Directory.CreateTempSubdirectory().FullName);
        return new FieldProtector(wrapper);
    }

    [Fact]
    public async Task Round_trip_and_rotation_keep_the_values()
    {
        var protector = NewProtector(out var wrapper);
        var row = await protector.ProtectAsync(3, new PayDetails(2_400_000, "HCBK 1", "HCWPI0003S"));
        Assert.DoesNotContain("2400000", System.Text.Encoding.UTF8.GetString(row.Salary));

        var v2 = await wrapper.RotateAsync();
        Assert.True(await protector.RewrapAsync(row, v2));
        Assert.EndsWith("/v2", row.KeyId);
        Assert.Equal(2_400_000, (await protector.UnprotectAsync(row)).AnnualSalary);
    }

    [Fact]
    public async Task A_salary_moved_to_another_row_fails_to_decrypt()
    {
        var protector = NewProtector(out _);
        var sneha = await protector.ProtectAsync(3, new PayDetails(2_400_000, "A", "B"));
        var copy = new SensitiveRecord { EmployeeId = 4, Salary = sneha.Salary, BankAccount = sneha.BankAccount, Pan = sneha.Pan, WrappedKey = sneha.WrappedKey, KeyId = sneha.KeyId };
        await Assert.ThrowsAnyAsync<CryptographicException>(() => protector.UnprotectAsync(copy));
    }

    [Fact]
    public void Uploads_are_judged_by_their_bytes()
    {
        Assert.Equal("application/pdf", UploadRules.Sniff("%PDF-1.7"u8));
        Assert.Null(UploadRules.Sniff("MZ\x90\0"u8));                         // a Windows .exe renamed to .pdf
        Assert.Null(UploadRules.Sniff("<html><script>"u8));
    }
}

public class ApiTests : IClassFixture<ApiTests.Factory>
{
    public sealed class Factory : WebApplicationFactory<Program>
    {
        public string Data { get; } = Directory.CreateTempSubdirectory("securehr-tests").FullName;
        protected override void ConfigureWebHost(IWebHostBuilder builder) => builder.UseSetting("DataFolder", Data);
    }

    private readonly Factory factory;
    private readonly DevTokenIssuer issuer;
    public ApiTests(Factory f) { factory = f; issuer = new DevTokenIssuer(f.Data); }

    private HttpClient As(string alias)
    {
        var p = Seed.People.First(x => x.Alias == alias);
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer",
            issuer.Issue($"{alias}@{Seed.DefaultDomain}", p.Name, p.Roles));
        return client;
    }

    [Theory]
    [InlineData("sneha.iyer", HttpStatusCode.OK)]
    [InlineData("ananya.gowda", HttpStatusCode.OK)]
    [InlineData("vikram.shetty", HttpStatusCode.Forbidden)]
    [InlineData("rohan.mehta", HttpStatusCode.Forbidden)]
    [InlineData("lakshmi.prasad", HttpStatusCode.Forbidden)]
    public async Task Who_can_read_Snehas_pay(string alias, HttpStatusCode expected)
    {
        var res = await As(alias).GetAsync("/api/employees/3/pay");
        Assert.Equal(expected, res.StatusCode);
        if (expected == HttpStatusCode.OK) Assert.Equal(2_400_000, (await res.Content.ReadFromJsonAsync<PayView>())!.AnnualSalary);
    }

    [Fact]
    public async Task Refusals_land_in_the_audit_log()
    {
        await As("vikram.shetty").GetAsync("/api/employees/3/pay");
        var log = await As("ananya.gowda").GetFromJsonAsync<List<AuditEvent>>("/api/audit");
        Assert.Contains(log!, a => a.Action == "ViewPay" && !a.Allowed && a.Actor.StartsWith("vikram.shetty") && a.TargetEmployeeId == 3);
    }

    [Fact]
    public async Task Tokens_without_our_scope_or_from_strangers_are_refused()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await factory.CreateClient().GetAsync("/api/me")).StatusCode);

        var forged = factory.CreateClient();   // signed with someone else's key
        var other = new DevTokenIssuer(Directory.CreateTempSubdirectory().FullName);
        forged.DefaultRequestHeaders.Authorization = new("Bearer", other.Issue("ananya.gowda@" + Seed.DefaultDomain, "Ananya", [Roles.HR]));
        Assert.Equal(HttpStatusCode.Unauthorized, (await forged.GetAsync("/api/employees/3/pay")).StatusCode);
    }

    [Fact]
    public async Task Leave_goes_up_the_line_and_never_to_yourself()
    {
        var created = await As("vikram.shetty").PostAsJsonAsync("/api/leave",
            new NewLeave(DateOnly.FromDateTime(DateTime.Today.AddDays(20)), DateOnly.FromDateTime(DateTime.Today.AddDays(21)), "Casual", "test"));
        var id = (await created.Content.ReadFromJsonAsync<IdOnly>())!.Id;

        Assert.Equal(HttpStatusCode.Forbidden, (await As("vikram.shetty").PostAsJsonAsync($"/api/leave/{id}/decision", new LeaveDecision(true))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await As("farhan.ali").PostAsJsonAsync($"/api/leave/{id}/decision", new LeaveDecision(true))).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await As("rohan.mehta").PostAsJsonAsync($"/api/leave/{id}/decision", new LeaveDecision(true))).StatusCode);
    }

    [Fact]
    public async Task Admins_rotate_keys_and_pay_still_reads()
    {
        Assert.Equal(HttpStatusCode.Forbidden, (await As("ananya.gowda").PostAsync("/api/admin/keys/rotate", null)).StatusCode);
        var rotated = await (await As("lakshmi.prasad").PostAsync("/api/admin/keys/rotate", null)).Content.ReadFromJsonAsync<RotateResult>();
        Assert.Equal(10, rotated!.Rewrapped);
        Assert.Equal(HttpStatusCode.OK, (await As("sneha.iyer").GetAsync("/api/employees/3/pay")).StatusCode);
    }

    [Fact]
    public async Task Payroll_export_is_HR_only_and_signed()
    {
        Assert.Equal(HttpStatusCode.Forbidden, (await As("rohan.mehta").GetAsync("/api/payroll/export")).StatusCode);
        var res = await As("ananya.gowda").GetAsync("/api/payroll/export");
        var body = await res.Content.ReadAsByteArrayAsync();
        var secret = File.ReadAllText(Path.Combine(factory.Data, "payroll-webhook.secret"));
        var expected = "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(System.Text.Encoding.UTF8.GetBytes(secret), body));
        Assert.Equal(expected, res.Headers.GetValues("X-SecureHR-Signature").Single());
        Assert.Contains("Sneha Iyer,200000", System.Text.Encoding.UTF8.GetString(body));
    }

    private sealed record IdOnly(int Id);
}
