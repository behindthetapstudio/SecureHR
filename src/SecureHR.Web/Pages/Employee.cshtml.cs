using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class EmployeeModel(HrApi api) : HrPage
{
    public Profile? Profile { get; private set; }
    public PayView? Pay { get; private set; }
    public string? PayDenied { get; private set; }
    public List<DocumentView> Docs { get; private set; } = [];
    public string? DocsDenied { get; private set; }

    public Task OnGetAsync(int id) => LoadAsync(id);

    public async Task OnPostPayAsync(int id)
    {
        await LoadAsync(id);
        if (Profile is null) return;
        try { Pay = await api.GetAsync<PayView>($"/api/employees/{id}/pay"); }
        catch (ApiDeniedException e) { PayDenied = e.Message; }
    }

    private async Task LoadAsync(int id)
    {
        if (!await TryAsync(async () => Profile = await api.GetAsync<Profile>($"/api/employees/{id}"))) return;
        try { Docs = await api.GetAsync<List<DocumentView>>($"/api/employees/{id}/documents"); }
        catch (ApiDeniedException e) { DocsDenied = e.Message; }
    }
}
