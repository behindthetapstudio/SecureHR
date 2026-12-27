using System.Diagnostics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace SecureHR.Core;

/// <summary>
/// Episode 12. Every sensitive read and every refusal is written twice: to the Audit table, so HR can see it in the
/// app, and to the log as a structured event, so it lands in Log Analytics where nobody in the app can edit it.
/// </summary>
public sealed class AuditLog(HrDb db, ILogger<AuditLog> log)
{
    public static readonly EventId AuditEventId = new(4000, "Audit");

    public async Task WriteAsync(Caller? caller, string action, int? target, Decision decision, string detail = "", CancellationToken ct = default)
    {
        var e = new AuditEvent
        {
            At = DateTimeOffset.UtcNow,
            Actor = caller?.Upn ?? "anonymous",
            ActorRoles = caller?.RoleList ?? "",
            Action = action,
            TargetEmployeeId = target,
            Allowed = decision.Allowed,
            Detail = string.IsNullOrEmpty(detail) ? decision.Reason : $"{decision.Reason}; {detail}",
            CorrelationId = Activity.Current?.TraceId.ToString() ?? "",
        };
        db.Audit.Add(e);
        await db.SaveChangesAsync(ct);

        // Message template, not string concatenation: each {Name} becomes its own column in Log Analytics.
        log.Log(decision.Allowed ? LogLevel.Information : LogLevel.Warning, AuditEventId,
            "Audit {AuditAction} by {Actor} on employee {TargetEmployeeId}: {Outcome} ({Reason})",
            action, e.Actor, target, decision.Allowed ? "allowed" : "denied", e.Detail);
    }

    public Task<List<AuditEvent>> RecentAsync(int take, CancellationToken ct = default) =>
        db.Audit.OrderByDescending(a => a.At).Take(take).ToListAsync(ct);
}
