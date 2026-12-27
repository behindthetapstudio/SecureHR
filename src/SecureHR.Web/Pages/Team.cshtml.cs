using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class TeamModel(HrApi api) : HrPage
{
    public List<DirectoryEntry> Team { get; private set; } = [];
    public int MyId { get; private set; }
    public async Task OnGetAsync() => await TryAsync(async () =>
    {
        MyId = (await api.GetAsync<Me>("/api/me")).Profile.Id;
        Team = await api.GetAsync<List<DirectoryEntry>>("/api/team");
    });
}
