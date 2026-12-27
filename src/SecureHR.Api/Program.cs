using Azure.Monitor.OpenTelemetry.AspNetCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Identity.Web;
using SecureHR.Api;
using SecureHR.Core;

var builder = WebApplication.CreateBuilder(args);
var config = builder.Configuration;

if (!string.IsNullOrEmpty(config["APPLICATIONINSIGHTS_CONNECTION_STRING"]))
    builder.Services.AddOpenTelemetry().UseAzureMonitor();

builder.Services.AddSecureHRCore(config);

// Episode 6. In Azure: validate Entra ID access tokens for our API's app registration (signature, issuer,
// audience, expiry) with Microsoft.Identity.Web. On the laptop: the same checks against the local dev issuer.
var entra = !string.IsNullOrEmpty(config["AzureAd:ClientId"]);
if (entra)
{
    builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
        .AddMicrosoftIdentityWebApi(o =>
        {
            config.Bind("AzureAd", o);
            o.MapInboundClaims = false;                       // keep "roles", "scp", "preferred_username" as Entra sends them
            o.TokenValidationParameters.RoleClaimType = "roles";
            o.TokenValidationParameters.NameClaimType = "name";
        }, o => config.Bind("AzureAd", o));
}
else
{
    var dev = new DevTokenIssuer(CoreSetup.DataFolder(config));
    builder.Services.AddSingleton(dev);
    builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
        .AddJwtBearer(o => { o.MapInboundClaims = false; o.TokenValidationParameters = dev.ValidationParameters(); });
}

// Every endpoint needs a valid token that carries our delegated scope. A token for some other API, or an
// app-only token without "scp", is refused before any of our code runs.
builder.Services.AddAuthorizationBuilder()
    .SetFallbackPolicy(Api.RequireScope)
    .AddPolicy("scope", Api.RequireScope);

builder.Services.AddProblemDetails();
var app = builder.Build();

await app.Services.InitializeSecureHRAsync(config);

app.UseExceptionHandler();
app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/healthz", () => Results.Ok(new { status = "ok", mode = entra ? "entra" : "local" })).AllowAnonymous();
app.MapHrApi();

app.Run();

public partial class Program;
