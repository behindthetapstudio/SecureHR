using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class DocumentsModel(HrApi api) : HrPage
{
    public List<DocumentView> Docs { get; private set; } = [];
    public string? Message { get; private set; }

    public Task OnGetAsync() => LoadAsync();

    /// <summary>The browser never talks to storage. The API checks access and streams the file; we pass it on.</summary>
    public async Task<IActionResult> OnGetOpenAsync(int id)
    {
        HttpResponseMessage? res = null;
        if (!await TryAsync(async () => res = await api.GetRawAsync($"/api/documents/{id}/content")))
        {
            await LoadAsync();
            return Page();
        }
        var name = res!.Content.Headers.ContentDisposition?.FileNameStar ?? res.Content.Headers.ContentDisposition?.FileName ?? "document";
        Response.RegisterForDispose(res);
        return File(await res.Content.ReadAsStreamAsync(), res.Content.Headers.ContentType?.MediaType ?? "application/octet-stream", name.Trim('"'));
    }

    public async Task OnPostAsync(IFormFile file, [FromForm] string category)
    {
        await TryAsync(async () =>
        {
            var me = await api.GetAsync<Me>("/api/me");
            using var form = new MultipartFormDataContent();
            var content = new StreamContent(file.OpenReadStream());
            form.Add(content, "file", file.FileName);
            form.Add(new StringContent(category ?? "Other"), "category");
            await api.PostAsync<DocumentView>($"/api/employees/{me.Profile.Id}/documents", form);
            Message = $"Uploaded {file.FileName}.";
        });
        await LoadAsync();
    }

    private async Task LoadAsync() => await TryAsync(async () =>
    {
        var me = await api.GetAsync<Me>("/api/me");
        Docs = await api.GetAsync<List<DocumentView>>($"/api/employees/{me.Profile.Id}/documents");
    });
}
