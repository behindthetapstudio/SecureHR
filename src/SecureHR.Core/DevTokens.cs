using System.Security.Claims;
using System.Security.Cryptography;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace SecureHR.Core;

/// <summary>
/// Laptop only. Stands in for Entra ID so the whole app runs with no Azure account: it signs JWTs with the same
/// claims Entra puts in an access token (roles, scp, preferred_username, aud). The API validates them exactly like
/// real ones, just against a local key. In Azure this class is never registered.
/// </summary>
public sealed class DevTokenIssuer
{
    public const string Issuer = "https://securehr.local/dev-issuer";
    public const string Audience = "api://securehr-local";

    public SymmetricSecurityKey Key { get; }

    public DevTokenIssuer(string dataFolder)
    {
        Directory.CreateDirectory(dataFolder);
        var path = Path.Combine(dataFolder, "dev-signing.key");
        if (!File.Exists(path)) File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(32));
        Key = new SymmetricSecurityKey(File.ReadAllBytes(path)) { KeyId = "dev" };
    }

    public string Issue(string upn, string name, IEnumerable<string> roles, TimeSpan? lifetime = null)
    {
        var claims = new List<Claim>
        {
            new("preferred_username", upn), new("name", name), new("scp", Scopes.Access),
            new("oid", Guid.NewGuid().ToString()), new("tid", "local"),
        };
        claims.AddRange(roles.Select(r => new Claim("roles", r)));
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer, Audience = Audience, Subject = new ClaimsIdentity(claims),
            Expires = DateTime.UtcNow.Add(lifetime ?? TimeSpan.FromHours(1)),
            SigningCredentials = new SigningCredentials(Key, SecurityAlgorithms.HmacSha256),
        });
    }

    public TokenValidationParameters ValidationParameters() => new()
    {
        ValidIssuer = Issuer, ValidAudience = Audience, IssuerSigningKey = Key,
        NameClaimType = "name", RoleClaimType = "roles", ClockSkew = TimeSpan.FromMinutes(1),
    };
}
