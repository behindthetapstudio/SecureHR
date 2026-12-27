using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class KeysModel(HrApi api) : HrPage
{
    public KeyStatus? Status { get; private set; }
    public RotateResult? Rotated { get; private set; }
    public async Task OnGetAsync() => await TryAsync(async () => Status = await api.GetAsync<KeyStatus>("/api/admin/keys"));
    public async Task OnPostAsync()
    {
        await TryAsync(async () => Rotated = await api.PostAsync<RotateResult>("/api/admin/keys/rotate", null));
        await OnGetAsync();
    }
}
