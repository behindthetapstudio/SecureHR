using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class LeaveModel(HrApi api) : HrPage
{
    public List<LeaveView> Requests { get; private set; } = [];
    public string? Message { get; private set; }
    public DateOnly From { get; } = DateOnly.FromDateTime(DateTime.Today.AddDays(7));
    public DateOnly To { get; } = DateOnly.FromDateTime(DateTime.Today.AddDays(8));

    public Task OnGetAsync() => LoadAsync();

    public async Task OnPostAsync([FromForm] DateOnly from, [FromForm] DateOnly to, [FromForm] string type, [FromForm] string? reason)
    {
        if (await TryAsync(() => api.PostAsync<object>("/api/leave", new NewLeave(from, to, type, reason ?? ""))))
            Message = "Request sent to your manager.";
        await LoadAsync();
    }

    public async Task OnPostDecideAsync(int id, bool approve)
    {
        if (await TryAsync(() => api.PostAsync<object>($"/api/leave/{id}/decision", new LeaveDecision(approve))))
            Message = approve ? "Approved." : "Rejected.";
        await LoadAsync();
    }

    private async Task LoadAsync() => await TryAsync(async () => Requests = await api.GetAsync<List<LeaveView>>("/api/leave"));
}
