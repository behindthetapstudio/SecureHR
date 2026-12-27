using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class IndexModel(HrApi api, IProfileSource directory) : HrPage
{
    public Me? Me { get; private set; }
    public DirectoryCard? Card { get; private set; }
    public int PendingApprovals { get; private set; }

    public async Task OnGetAsync()
    {
        await TryAsync(async () =>
        {
            Me = await api.GetAsync<Me>("/api/me");
            Card = await directory.GetAsync(User);
            PendingApprovals = (await api.GetAsync<List<LeaveView>>("/api/leave")).Count(l => l.CanDecide);
        });
    }
}
