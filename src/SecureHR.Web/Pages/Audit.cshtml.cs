using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class AuditModel(HrApi api) : HrPage
{
    public List<AuditEvent> Events { get; private set; } = [];
    public Dictionary<int, string> Names { get; private set; } = [];
    public async Task OnGetAsync() => await TryAsync(async () =>
    {
        Events = await api.GetAsync<List<AuditEvent>>("/api/audit?take=100");
        Names = (await api.GetAsync<List<DirectoryEntry>>("/api/employees")).ToDictionary(p => p.Id, p => p.Name);
    });
}
