namespace SecureHR.Web;

/// <summary>Browser-side defences, sent with every response (episode 14).</summary>
public sealed class SecurityHeaders(RequestDelegate next)
{
    public Task InvokeAsync(HttpContext ctx)
    {
        var h = ctx.Response.Headers;
        // Only our own scripts, styles and images. No inline script, no other origins, and nobody may frame us.
        h.ContentSecurityPolicy = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; " +
                                  "frame-ancestors 'none'; form-action 'self'; base-uri 'self'";
        h.XContentTypeOptions = "nosniff";
        h["Referrer-Policy"] = "no-referrer";
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
        h.CacheControl = "no-store";            // HR pages must not sit in a shared cache or the back button
        return next(ctx);
    }
}

/// <summary>
/// Episode 14. Behind Azure Front Door, the app should only answer requests that came through *our* Front Door
/// profile. Front Door adds X-Azure-FDID with the profile's id; anything else (someone hitting the Container App's
/// own URL directly, or another Front Door profile) gets a 403.
/// </summary>
public sealed class FrontDoorGuard(RequestDelegate next, IConfiguration config, ILogger<FrontDoorGuard> log)
{
    public Task InvokeAsync(HttpContext ctx)
    {
        var expected = config["FrontDoor:Id"];
        if (string.IsNullOrEmpty(expected) || ctx.Request.Path.StartsWithSegments("/healthz")) return next(ctx);
        if (string.Equals(ctx.Request.Headers["X-Azure-FDID"], expected, StringComparison.OrdinalIgnoreCase)) return next(ctx);
        log.LogWarning("Blocked request that bypassed Front Door: {Path} from {Ip}", ctx.Request.Path, ctx.Connection.RemoteIpAddress);
        ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
        return ctx.Response.WriteAsync("Please use the official SecureHR address.");
    }
}
