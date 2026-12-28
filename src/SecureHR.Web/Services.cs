using System.Text.Json;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using Microsoft.Graph;
using Microsoft.Identity.Web;
using SecureHR.Core;

namespace SecureHR.Web;

// ── Tokens ─────────────────────────────────────────────────────────────────────────────────────────────────────
public interface ITokenSource
{
    Task<string> GetApiTokenAsync(ClaimsPrincipal user);
}

/// <summary>Azure: Microsoft.Identity.Web gets (and caches, and refreshes) an access token for our API, issued to the
/// signed-in user, with the HR.Access scope. If consent is missing it throws, and [AuthorizeForScopes] re-challenges.</summary>
public sealed class EntraTokenSource(ITokenAcquisition tokens, IConfiguration config) : ITokenSource
{
    public Task<string> GetApiTokenAsync(ClaimsPrincipal user) =>
        tokens.GetAccessTokenForUserAsync([config["HrApi:Scope"]!], user: user);
}

/// <summary>Laptop: mint the same kind of token locally for the user picked on the sign-in page.</summary>
public sealed class DevTokenSource(DevTokenIssuer issuer) : ITokenSource
{
    public Task<string> GetApiTokenAsync(ClaimsPrincipal user) =>
        Task.FromResult(issuer.Issue(user.FindFirstValue("preferred_username")!, user.FindFirstValue("name")!,
            user.FindAll("roles").Select(c => c.Value)));
}

// ── The API client ─────────────────────────────────────────────────────────────────────────────────────────────
public sealed class ApiDeniedException(string title, string reason) : Exception(reason)
{
    public string Title { get; } = title;
}

public sealed class HrApi(HttpClient http, ITokenSource tokens, IHttpContextAccessor context)
{
    private async Task<HttpRequestMessage> RequestAsync(HttpMethod method, string path)
    {
        var req = new HttpRequestMessage(method, path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await tokens.GetApiTokenAsync(context.HttpContext!.User));
        return req;
    }

    private static async Task EnsureAsync(HttpResponseMessage res)
    {
        if (res.IsSuccessStatusCode) return;
        if (res.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
        {
            // Refusals from our own rules carry a JSON problem; the token checks in front of them (401, or the scope
            // policy's 403) send an empty body. Found in episode 17: never assume there's JSON to read.
            var body = await res.Content.ReadAsStringAsync();
            var p = body.Length > 0 ? JsonSerializer.Deserialize<Problem>(body, JsonSerializerOptions.Web) : null;
            throw res.StatusCode == HttpStatusCode.Unauthorized && p is null
                ? new ApiDeniedException("Not accepted by the HR API", "The API refused the access token. Sign out and in again; if it keeps happening, IT should check the API's audience setting.")
                : new ApiDeniedException(p?.Title ?? "Access denied", p?.Detail ?? "");
        }
        if (res.StatusCode == HttpStatusCode.BadRequest)
        {
            var v = await res.Content.ReadFromJsonAsync<Validation>();
            throw new InvalidOperationException(string.Join(" ", v?.Errors?.SelectMany(e => e.Value) ?? ["The request wasn't valid."]));
        }
        res.EnsureSuccessStatusCode();
    }

    public async Task<T> GetAsync<T>(string path)
    {
        using var res = await http.SendAsync(await RequestAsync(HttpMethod.Get, path));
        await EnsureAsync(res);
        return (await res.Content.ReadFromJsonAsync<T>())!;
    }

    public async Task<T?> PostAsync<T>(string path, object? body)
    {
        var req = await RequestAsync(HttpMethod.Post, path);
        if (body is HttpContent content) req.Content = content;
        else if (body is not null) req.Content = JsonContent.Create(body);
        using var res = await http.SendAsync(req);
        await EnsureAsync(res);
        return res.Content.Headers.ContentLength is > 0 ? await res.Content.ReadFromJsonAsync<T>() : default;
    }

    /// <summary>For files: the response is streamed straight from the API to the browser.</summary>
    public async Task<HttpResponseMessage> GetRawAsync(string path)
    {
        var res = await http.SendAsync(await RequestAsync(HttpMethod.Get, path), HttpCompletionOption.ResponseHeadersRead);
        await EnsureAsync(res);
        return res;
    }

    private sealed record Problem(string? Title, string? Detail);
    private sealed record Validation(Dictionary<string, string[]>? Errors);
}

// ── Microsoft Graph (episode 7) ────────────────────────────────────────────────────────────────────────────────
public sealed record DirectoryCard(string Source, string DisplayName, string? JobTitle, string? Mail, string? ManagerName);

public interface IProfileSource
{
    Task<DirectoryCard> GetAsync(ClaimsPrincipal user);
}

/// <summary>Azure: ask Microsoft Graph, as the signed-in user, for their own Entra profile and their manager.
/// Delegated User.Read is enough for both; the app can't read anyone else's profile.</summary>
public sealed class GraphProfileSource(GraphServiceClient graph) : IProfileSource
{
    public async Task<DirectoryCard> GetAsync(ClaimsPrincipal user)
    {
        var me = await graph.Me.GetAsync(r => r.QueryParameters.Select = ["displayName", "jobTitle", "mail", "userPrincipalName"]);
        string? manager = null;
        try { manager = (await graph.Me.Manager.GetAsync()) is Microsoft.Graph.Models.User u ? u.DisplayName : null; }
        catch (Microsoft.Graph.Models.ODataErrors.ODataError) { /* no manager set in Entra ID */ }
        return new DirectoryCard("Microsoft Graph", me?.DisplayName ?? "", me?.JobTitle, me?.Mail ?? me?.UserPrincipalName, manager);
    }
}

public sealed class LocalProfileSource : IProfileSource
{
    public Task<DirectoryCard> GetAsync(ClaimsPrincipal user)
    {
        var alias = (user.FindFirstValue("preferred_username") ?? "").Split('@')[0];
        var p = Seed.People.FirstOrDefault(x => x.Alias == alias);
        var manager = p?.ManagerId is int m ? Seed.People.First(x => x.Id == m).Name : null;
        return Task.FromResult(new DirectoryCard("Local directory (Graph in Azure)", p?.Name ?? "", p?.Title,
            user.FindFirstValue("preferred_username"), manager));
    }
}

// ── Formatting ─────────────────────────────────────────────────────────────────────────────────────────────────
public static class Fmt
{
    private static readonly CultureInfo India = CultureInfo.GetCultureInfo("en-IN");
    public static string Rupees(long amount) => "₹" + amount.ToString("#,##,##0", India);
    public static string Size(long bytes) => bytes < 1024 * 1024 ? $"{bytes / 1024.0:0} KB" : $"{bytes / 1048576.0:0.0} MB";
    public static string Initials(string name) => string.Concat(name.Split(' ', StringSplitOptions.RemoveEmptyEntries).Take(2).Select(w => w[0]));
}
