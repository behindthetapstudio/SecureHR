namespace SecureHR.Core;

// What the API sends and receives. Shared so the web app reads exactly what the API writes.
public sealed record DirectoryEntry(int Id, string Name, string Title, string Department, string Location, int? ManagerId);
public sealed record Profile(int Id, string Name, string Upn, string Title, string Department, string Location,
    DateOnly JoinedOn, int? ManagerId, string? ManagerName, int DirectReports);
public sealed record Me(Profile Profile, string[] Roles, IReadOnlyList<KeyValuePair<string, string>> TokenClaims);
public sealed record PayView(int EmployeeId, long AnnualSalary, string BankAccount, string Pan, string KeyId);
public sealed record LeaveView(int Id, int EmployeeId, string EmployeeName, DateOnly From, DateOnly To, int Days,
    string Type, string Reason, string Status, string? DecidedBy, bool CanDecide);
public sealed record NewLeave(DateOnly From, DateOnly To, string Type, string Reason);
public sealed record LeaveDecision(bool Approve);
public sealed record DocumentView(int Id, int EmployeeId, string FileName, string Category, long Size, DateTimeOffset UploadedAt);
public sealed record KeyStatus(string CurrentKeyId, IReadOnlyDictionary<string, int> RowsPerKey);
public sealed record RotateResult(string OldKeyId, string NewKeyId, int Rewrapped);

