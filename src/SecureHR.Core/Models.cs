namespace SecureHR.Core;

/// <summary>The four app roles. In Azure they are app roles on the API's app registration, assigned to users in
/// Entra ID, and they arrive in the access token's "roles" claim. Locally the dev sign-in puts the same values there.</summary>
public static class Roles
{
    public const string Employee = "HR.Employee";
    public const string Manager = "HR.Manager";
    public const string HR = "HR.Admin.People";   // the HR team: sees salaries, never changes the system
    public const string Admin = "HR.Admin.System"; // IT: runs the system, never sees salaries
    public static readonly string[] All = [Employee, Manager, HR, Admin];

    public static string Label(string role) => role switch
    {
        Employee => "Employee", Manager => "Manager", HR => "HR", Admin => "IT admin", _ => role,
    };
}

/// <summary>The delegated permission (scope) the web app asks for when it calls the API on a user's behalf.</summary>
public static class Scopes
{
    public const string Access = "HR.Access";
}

/// <summary>Public profile: what everyone in the company may see in the directory.</summary>
public class Employee
{
    public int Id { get; set; }
    public string Upn { get; set; } = "";          // the user's sign-in name, matched to the token's preferred_username
    public string Name { get; set; } = "";
    public string Title { get; set; } = "";
    public string Department { get; set; } = "";
    public string Location { get; set; } = "";
    public int? ManagerId { get; set; }
    public DateOnly JoinedOn { get; set; }
}

/// <summary>Private data, one row per employee, every field encrypted (envelope encryption, episode 10).</summary>
public class SensitiveRecord
{
    public int EmployeeId { get; set; }
    public byte[] Salary { get; set; } = [];       // AES-GCM ciphertext of the annual salary in rupees
    public byte[] BankAccount { get; set; } = [];
    public byte[] Pan { get; set; } = [];
    public byte[] WrappedKey { get; set; } = [];   // this row's data key, wrapped by the key-encryption key
    public string KeyId { get; set; } = "";        // which key (and version) wrapped it
}

public enum LeaveStatus { Pending, Approved, Rejected }

public class LeaveRequest
{
    public int Id { get; set; }
    public int EmployeeId { get; set; }
    public DateOnly From { get; set; }
    public DateOnly To { get; set; }
    public string Type { get; set; } = "Earned";
    public string Reason { get; set; } = "";
    public LeaveStatus Status { get; set; }
    public int? DecidedById { get; set; }
    public DateTimeOffset RequestedAt { get; set; }
}

public class HrDocument
{
    public int Id { get; set; }
    public int EmployeeId { get; set; }
    public string FileName { get; set; } = "";
    public string Category { get; set; } = "";     // Offer letter, Payslip, ID proof...
    public string BlobName { get; set; } = "";
    public long Size { get; set; }
    public DateTimeOffset UploadedAt { get; set; }
}

/// <summary>Who tried to see or change what, and whether they were allowed. Written for every sensitive action.</summary>
public class AuditEvent
{
    public long Id { get; set; }
    public DateTimeOffset At { get; set; }
    public string Actor { get; set; } = "";
    public string ActorRoles { get; set; } = "";
    public string Action { get; set; } = "";
    public int? TargetEmployeeId { get; set; }
    public bool Allowed { get; set; }
    public string Detail { get; set; } = "";
    public string CorrelationId { get; set; } = "";
}

/// <summary>The caller, as the API sees them after validating the token.</summary>
public sealed record Caller(int EmployeeId, string Upn, string Name, IReadOnlySet<string> Roles)
{
    public bool Has(string role) => Roles.Contains(role);
    public string RoleList => string.Join(",", Roles.Select(Core.Roles.Label));
}
