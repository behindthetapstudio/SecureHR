using Microsoft.AspNetCore.Mvc.RazorPages;
using SecureHR.Core;

namespace SecureHR.Web.Pages;

/// <summary>Base for every page: knows the user's roles (for showing menu items only; the API decides access),
/// and turns an API refusal into a friendly "Access denied" card instead of an error page.</summary>
public abstract class HrPage : PageModel
{
    public string? DeniedTitle { get; protected set; }
    public string? DeniedReason { get; protected set; }
    public string? Error { get; protected set; }

    public bool IsManager => User.IsInRole(Roles.Manager);
    public bool IsHR => User.IsInRole(Roles.HR);
    public bool IsAdmin => User.IsInRole(Roles.Admin);

    protected async Task<bool> TryAsync(Func<Task> action)
    {
        try { await action(); return true; }
        catch (ApiDeniedException e) { DeniedTitle = e.Title; DeniedReason = e.Message; return false; }
        catch (InvalidOperationException e) { Error = e.Message; return false; }
    }
}
