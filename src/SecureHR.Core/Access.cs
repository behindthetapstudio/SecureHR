namespace SecureHR.Core;

public sealed record Decision(bool Allowed, string Reason)
{
    public static Decision Allow(string why) => new(true, why);
    public static Decision Deny(string why) => new(false, why);
}

/// <summary>
/// Every access rule in one place, as plain code you can unit test (episodes 4 and 5).
/// Roles answer "what kind of person is this?"; the reporting line answers "is this person theirs?".
/// Both checks happen in the API, never only in the web page.
/// </summary>
public sealed class AccessPolicy(IReadOnlyDictionary<int, int?> managerOf)
{
    /// <summary>True when <paramref name="managerId"/> is anywhere above <paramref name="employeeId"/> in the reporting line.</summary>
    public bool Manages(int managerId, int employeeId)
    {
        var seen = new HashSet<int>();
        int? current = managerOf.GetValueOrDefault(employeeId);
        while (current is int m && seen.Add(m))   // the HashSet stops a bad loop in the data from hanging us
        {
            if (m == managerId) return true;
            current = managerOf.GetValueOrDefault(m);
        }
        return false;
    }

    public Decision ViewDirectory(Caller c) =>
        c.Roles.Count > 0 ? Decision.Allow("signed-in staff") : Decision.Deny("no HR role assigned");

    public Decision ViewProfile(Caller c, int target)
    {
        if (c.EmployeeId == target) return Decision.Allow("own profile");
        if (c.Has(Roles.HR)) return Decision.Allow("HR");
        if (c.Has(Roles.Admin)) return Decision.Allow("IT support");
        if (c.Has(Roles.Manager) && Manages(c.EmployeeId, target)) return Decision.Allow("in your reporting line");
        return Decision.Deny("not your profile, not your team");
    }

    /// <summary>Salary, bank account and PAN: the person themselves and HR. Not managers, not IT (separation of duties).</summary>
    public Decision ViewSensitive(Caller c, int target)
    {
        if (c.EmployeeId == target) return Decision.Allow("own pay details");
        if (c.Has(Roles.HR)) return Decision.Allow("HR");
        if (c.Has(Roles.Admin)) return Decision.Deny("IT admins run the system but never see pay");
        if (c.Has(Roles.Manager) && Manages(c.EmployeeId, target)) return Decision.Deny("managers see their team, not its pay");
        return Decision.Deny("pay is private");
    }

    public Decision ViewTeam(Caller c) =>
        c.Has(Roles.Manager) ? Decision.Allow("manager") : Decision.Deny("only managers have a team view");

    public Decision ViewLeave(Caller c, int requester)
    {
        if (c.EmployeeId == requester) return Decision.Allow("your leave");
        if (c.Has(Roles.HR)) return Decision.Allow("HR");
        if (c.Has(Roles.Manager) && Manages(c.EmployeeId, requester)) return Decision.Allow("in your reporting line");
        return Decision.Deny("not your team's leave");
    }

    public Decision DecideLeave(Caller c, int requester)
    {
        if (c.EmployeeId == requester) return Decision.Deny("you can't approve your own leave");
        if (c.Has(Roles.Manager) && Manages(c.EmployeeId, requester)) return Decision.Allow("in your reporting line");
        if (c.Has(Roles.HR)) return Decision.Allow("HR");
        return Decision.Deny("not your team");
    }

    public Decision ViewDocument(Caller c, int owner)
    {
        if (c.EmployeeId == owner) return Decision.Allow("your document");
        if (c.Has(Roles.HR)) return Decision.Allow("HR");
        return Decision.Deny("documents are private to the employee and HR");
    }

    public Decision UploadDocument(Caller c, int owner) => ViewDocument(c, owner);

    public Decision ViewAudit(Caller c) =>
        c.Has(Roles.HR) || c.Has(Roles.Admin) ? Decision.Allow("HR or IT") : Decision.Deny("audit log is for HR and IT");

    public Decision ExportPayroll(Caller c) =>
        c.Has(Roles.HR) ? Decision.Allow("HR") : Decision.Deny("only HR exports payroll");

    public Decision RotateKeys(Caller c) =>
        c.Has(Roles.Admin) ? Decision.Allow("IT admin") : Decision.Deny("only IT admins rotate keys");
}
