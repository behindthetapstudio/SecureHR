using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class SecurityModel(HrApi api) : HrPage
{
    private static readonly string[] Shown = ["name", "preferred_username", "roles", "tid", "oid", "aud", "iss", "scp", "exp"];
    public List<KeyValuePair<string, string>> WebClaims { get; private set; } = [];
    public IReadOnlyList<KeyValuePair<string, string>> ApiClaims { get; private set; } = [];
    public async Task OnGetAsync()
    {
        WebClaims = User.Claims.Where(c => Shown.Contains(c.Type)).Select(c => new KeyValuePair<string, string>(c.Type, c.Value)).ToList();
        await TryAsync(async () => ApiClaims = (await api.GetAsync<Me>("/api/me")).TokenClaims);
    }
}
