using System.Security.Claims;
using Azure.Monitor.OpenTelemetry.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Identity.Web;
using Microsoft.Identity.Web.UI;
using SecureHR.Core;
using SecureHR.Web;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;

if (!string.IsNullOrEmpty(config["APPLICATIONINSIGHTS_CONNECTION_STRING"]))
    builder.Services.AddOpenTelemetry().UseAzureMonitor();

var entra = !string.IsNullOrEmpty(config["AzureAd:ClientId"]);
var pages = builder.Services.AddRazorPages(o => o.Conventions.AllowAnonymousToPage("/SignIn"));

if (entra)
{
    // Episode 3: OpenID Connect sign-in with Entra ID. Episode 6: the same sign-in also gets us an access token for
    // our API (HR.Access) and for Microsoft Graph (User.Read), cached per user and refreshed automatically.
    builder.Services.AddAuthentication(OpenIdConnectDefaults.AuthenticationScheme)
        .AddMicrosoftIdentityWebApp(config.GetSection("AzureAd"))
        .EnableTokenAcquisitionToCallDownstreamApi([config["HrApi:Scope"]!])
        .AddMicrosoftGraph(config.GetSection("Graph"))
        .AddInMemoryTokenCaches();
    builder.Services.Configure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, o =>
    {
        o.MapInboundClaims = false;
        o.TokenValidationParameters.RoleClaimType = "roles";   // app roles from Entra ID
        o.TokenValidationParameters.NameClaimType = "name";
    });
    pages.AddMicrosoftIdentityUI();
    builder.Services.AddScoped<ITokenSource, EntraTokenSource>();
    builder.Services.AddScoped<IProfileSource, GraphProfileSource>();
}
else
{
    // Laptop: a cookie, and a sign-in page where you pick one of the Hoysala Cycleworks people.
    builder.Services.AddSingleton(new DevTokenIssuer(CoreSetup.DataFolder(config)));
    builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
        .AddCookie(o =>
        {
            o.LoginPath = "/SignIn";
            o.Cookie.Name = "securehr.dev";
            o.ExpireTimeSpan = TimeSpan.FromHours(8);
            o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.Redirect("/Denied"); return Task.CompletedTask; };
        });
    builder.Services.AddSingleton<ITokenSource, DevTokenSource>();
    builder.Services.AddSingleton<IProfileSource, LocalProfileSource>();
}

builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
builder.Services.AddHttpContextAccessor();
builder.Services.AddHttpClient<HrApi>(c => c.BaseAddress = new Uri(config["HrApi:BaseUrl"]!));

// The cookies say "secure" when the request came in over HTTPS at Front Door or the Container Apps ingress.
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedFor | Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedProto | Microsoft.AspNetCore.HttpOverrides.ForwardedHeaders.XForwardedHost;
    o.KnownIPNetworks.Clear(); o.KnownProxies.Clear();
});

var app = builder.Build();

app.UseForwardedHeaders();
app.UseMiddleware<FrontDoorGuard>();
app.UseMiddleware<SecurityHeaders>();
if (!app.Environment.IsDevelopment()) { app.UseExceptionHandler("/Error"); app.UseHsts(); }
app.UseStaticFiles();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/healthz", () => Results.Ok(new { status = "ok", mode = entra ? "entra" : "local" })).AllowAnonymous();

if (entra)
{
    app.MapControllers();
}
else
{
    app.MapPost("/SignIn/{alias}", async (string alias, HttpContext http) =>
    {
        var p = Seed.People.FirstOrDefault(x => x.Alias == alias);
        if (p is null) return Results.BadRequest();
        var domain = config["Seed:Domain"] ?? Seed.DefaultDomain;
        var claims = new List<Claim> { new("name", p.Name), new("preferred_username", $"{p.Alias}@{domain}") };
        claims.AddRange(p.Roles.Select(r => new Claim("roles", r)));
        await http.SignInAsync(new ClaimsPrincipal(new ClaimsIdentity(claims, "dev", "name", "roles")));
        return Results.Redirect("/");
    }).AllowAnonymous();
    app.MapPost("/SignOut", async (HttpContext http) => { await http.SignOutAsync(); return Results.Redirect("/SignIn"); });
}

app.MapRazorPages();
app.Run();

public partial class Program;
