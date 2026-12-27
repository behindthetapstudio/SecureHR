using Microsoft.AspNetCore.Mvc;
using Microsoft.Identity.Web;
using SecureHR.Core;
namespace SecureHR.Web.Pages;

[AuthorizeForScopes(ScopeKeySection = "HrApi:Scope")]
public class DirectoryModel(HrApi api) : HrPage
{
    public List<DirectoryEntry> People { get; private set; } = [];
    public async Task OnGetAsync() => await TryAsync(async () => People = await api.GetAsync<List<DirectoryEntry>>("/api/employees"));

    /// <summary>HR only (the API checks). Passes the API's signature header through with the file.</summary>
    public async Task<IActionResult> OnGetExportAsync()
    {
        HttpResponseMessage? res = null;
        if (!await TryAsync(async () => res = await api.GetRawAsync("/api/payroll/export")))
        {
            await OnGetAsync();
            return Page();
        }
        Response.RegisterForDispose(res!);
        if (res!.Headers.TryGetValues("X-SecureHR-Signature", out var sig)) Response.Headers["X-SecureHR-Signature"] = sig.First();
        return File(await res.Content.ReadAsStreamAsync(), "text/csv", res.Content.Headers.ContentDisposition?.FileName?.Trim('"') ?? "payroll.csv");
    }
}
