using Azure.Core;
using Azure.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace SecureHR.Core;

public static class CoreSetup
{
    /// <summary>The .data folder at the repo root (found by walking up to SecureHR.slnx), or DataFolder from config.</summary>
    public static string DataFolder(IConfiguration config)
    {
        if (config["DataFolder"] is { Length: > 0 } configured) return configured;
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "SecureHR.slnx"))) return Path.Combine(dir.FullName, ".data");
        return Path.Combine(AppContext.BaseDirectory, ".data");
    }

    public static string? SamplesFolder()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (Directory.Exists(Path.Combine(dir.FullName, "samples"))) return Path.Combine(dir.FullName, "samples");
        return null;
    }

    /// <summary>One credential for every Azure service: the app's user-assigned managed identity in Azure, your
    /// own az login on the laptop. No keys, no connection-string passwords (episode 8).</summary>
    public static TokenCredential Credential(IConfiguration config) =>
        new DefaultAzureCredential(new DefaultAzureCredentialOptions { ManagedIdentityClientId = config["AZURE_CLIENT_ID"] });

    public static IServiceCollection AddSecureHRCore(this IServiceCollection services, IConfiguration config)
    {
        var data = DataFolder(config);
        Directory.CreateDirectory(data);
        if (string.IsNullOrEmpty(config["Payroll:WebhookSecret"]))
        {
            // Laptop only: a random secret in .data. In Azure this setting is a Key Vault reference.
            var file = Path.Combine(data, "payroll-webhook.secret");
            if (!File.Exists(file)) File.WriteAllText(file, Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)));
            config["Payroll:WebhookSecret"] = File.ReadAllText(file);
        }
        var credential = Credential(config);
        services.AddSingleton(credential);

        // Azure SQL with Entra authentication: the connection string has no password, only
        // "Authentication=Active Directory Managed Identity" and the identity's client id.
        var sql = config["Sql:ConnectionString"];
        services.AddDbContext<HrDb>(o =>
        {
            if (string.IsNullOrEmpty(sql)) o.UseSqlite($"Data Source={Path.Combine(data, "securehr.db")}");
            else o.UseSqlServer(sql, s => s.EnableRetryOnFailure(5));
        });

        if (config["KeyVault:Uri"] is { Length: > 0 } vault)
            services.AddSingleton<IKeyWrapper>(new KeyVaultKeyWrapper(new Uri(vault), config["KeyVault:KeyName"] ?? "hr-fields", credential));
        else
            services.AddSingleton<IKeyWrapper>(new LocalKeyWrapper(data));
        services.AddSingleton<FieldProtector>();

        if (config["Storage:BlobEndpoint"] is { Length: > 0 } blob)
            services.AddSingleton<IDocumentStore>(new BlobDocumentStore(new Uri(blob), credential));
        else
            services.AddSingleton<IDocumentStore>(new LocalDocumentStore(data));

        services.AddScoped<AuditLog>();
        services.AddScoped(sp =>
        {
            var db = sp.GetRequiredService<HrDb>();
            return new AccessPolicy(db.Employees.AsNoTracking().ToDictionary(e => e.Id, e => e.ManagerId));
        });
        return services;
    }

    public static async Task InitializeSecureHRAsync(this IServiceProvider services, IConfiguration config)
    {
        using var scope = services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<HrDb>();
        await db.Database.EnsureCreatedAsync();
        await Seed.RunAsync(db, scope.ServiceProvider.GetRequiredService<FieldProtector>(),
            scope.ServiceProvider.GetRequiredService<IDocumentStore>(), config["Seed:Domain"] ?? Seed.DefaultDomain, SamplesFolder());
    }
}
