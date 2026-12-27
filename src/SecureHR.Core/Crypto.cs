using System.Security.Cryptography;
using System.Text;
using Azure.Core;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace SecureHR.Core;

/// <summary>Wraps and unwraps data keys with a key-encryption key (KEK) that the app never sees in plain form.</summary>
public interface IKeyWrapper
{
    Task<string> CurrentKeyIdAsync(CancellationToken ct = default);
    Task<byte[]> WrapAsync(string keyId, byte[] dataKey, CancellationToken ct = default);
    Task<byte[]> UnwrapAsync(string keyId, byte[] wrapped, CancellationToken ct = default);
    /// <summary>Creates a new version of the KEK and returns its id. Old versions stay usable for unwrapping.</summary>
    Task<string> RotateAsync(CancellationToken ct = default);
}

/// <summary>
/// Azure Key Vault: the RSA key lives in the vault and never leaves it. Wrap and unwrap are operations the vault
/// performs for us, with our managed identity, and every one of them shows up in the vault's logs.
/// </summary>
public sealed class KeyVaultKeyWrapper(Uri vaultUri, string keyName, TokenCredential credential) : IKeyWrapper
{
    private readonly KeyClient keys = new(vaultUri, credential);

    public async Task<string> CurrentKeyIdAsync(CancellationToken ct = default) =>
        (await keys.GetKeyAsync(keyName, cancellationToken: ct)).Value.Id.ToString();

    public async Task<byte[]> WrapAsync(string keyId, byte[] dataKey, CancellationToken ct = default) =>
        (await new CryptographyClient(new Uri(keyId), credential).WrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, dataKey, ct)).EncryptedKey;

    public async Task<byte[]> UnwrapAsync(string keyId, byte[] wrapped, CancellationToken ct = default) =>
        (await new CryptographyClient(new Uri(keyId), credential).UnwrapKeyAsync(KeyWrapAlgorithm.RsaOaep256, wrapped, ct)).Key;

    public async Task<string> RotateAsync(CancellationToken ct = default) =>
        (await keys.RotateKeyAsync(keyName, ct)).Value.Id.ToString();
}

/// <summary>On the laptop: RSA keys in files under .data/keys, one per version. Same contract, no Azure needed.</summary>
public sealed class LocalKeyWrapper : IKeyWrapper
{
    private readonly string folder;
    private readonly object gate = new();

    public LocalKeyWrapper(string dataFolder)
    {
        folder = Path.Combine(dataFolder, "keys");
        Directory.CreateDirectory(folder);
        if (!Directory.EnumerateFiles(folder, "kek-v*.pem").Any()) CreateVersion(1);
    }

    private static string Id(int v) => $"local:hr-fields/v{v}";
    private string PathFor(int v) => Path.Combine(folder, $"kek-v{v}.pem");
    private int Latest => Directory.EnumerateFiles(folder, "kek-v*.pem")
        .Select(f => int.Parse(Path.GetFileNameWithoutExtension(f)[5..])).Max();

    private void CreateVersion(int v)
    {
        using var rsa = RSA.Create(3072);
        File.WriteAllText(PathFor(v), rsa.ExportRSAPrivateKeyPem());
    }

    private RSA Load(string keyId)
    {
        var v = int.Parse(keyId[(keyId.LastIndexOf("/v", StringComparison.Ordinal) + 2)..]);
        var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(PathFor(v)));
        return rsa;
    }

    public Task<string> CurrentKeyIdAsync(CancellationToken ct = default) => Task.FromResult(Id(Latest));

    public Task<byte[]> WrapAsync(string keyId, byte[] dataKey, CancellationToken ct = default)
    {
        using var rsa = Load(keyId);
        return Task.FromResult(rsa.Encrypt(dataKey, RSAEncryptionPadding.OaepSHA256));
    }

    public Task<byte[]> UnwrapAsync(string keyId, byte[] wrapped, CancellationToken ct = default)
    {
        using var rsa = Load(keyId);
        return Task.FromResult(rsa.Decrypt(wrapped, RSAEncryptionPadding.OaepSHA256));
    }

    public Task<string> RotateAsync(CancellationToken ct = default)
    {
        lock (gate) { CreateVersion(Latest + 1); }
        return CurrentKeyIdAsync(ct);
    }
}

public sealed record PayDetails(long AnnualSalary, string BankAccount, string Pan);

/// <summary>
/// Envelope encryption (episode 10). Each employee's row gets its own random 256-bit data key. The fields are
/// encrypted with AES-GCM under that key, and only the data key goes to Key Vault to be wrapped. A stolen database
/// backup is useless without the vault, and the vault never sees the salaries.
/// </summary>
public sealed class FieldProtector(IKeyWrapper wrapper)
{
    private const int NonceSize = 12, TagSize = 16;

    public async Task<SensitiveRecord> ProtectAsync(int employeeId, PayDetails pay, CancellationToken ct = default)
    {
        var dataKey = RandomNumberGenerator.GetBytes(32);
        try
        {
            var keyId = await wrapper.CurrentKeyIdAsync(ct);
            return new SensitiveRecord
            {
                EmployeeId = employeeId,
                Salary = Seal(dataKey, employeeId, "salary", pay.AnnualSalary.ToString()),
                BankAccount = Seal(dataKey, employeeId, "bank", pay.BankAccount),
                Pan = Seal(dataKey, employeeId, "pan", pay.Pan),
                WrappedKey = await wrapper.WrapAsync(keyId, dataKey, ct),
                KeyId = keyId,
            };
        }
        finally { CryptographicOperations.ZeroMemory(dataKey); }
    }

    public async Task<PayDetails> UnprotectAsync(SensitiveRecord r, CancellationToken ct = default)
    {
        var dataKey = await wrapper.UnwrapAsync(r.KeyId, r.WrappedKey, ct);
        try
        {
            return new PayDetails(
                long.Parse(Open(dataKey, r.EmployeeId, "salary", r.Salary)),
                Open(dataKey, r.EmployeeId, "bank", r.BankAccount),
                Open(dataKey, r.EmployeeId, "pan", r.Pan));
        }
        finally { CryptographicOperations.ZeroMemory(dataKey); }
    }

    /// <summary>Key rotation: unwrap with the old KEK version, wrap with the new one. The fields themselves don't change.</summary>
    public async Task<bool> RewrapAsync(SensitiveRecord r, string newKeyId, CancellationToken ct = default)
    {
        if (r.KeyId == newKeyId) return false;
        var dataKey = await wrapper.UnwrapAsync(r.KeyId, r.WrappedKey, ct);
        try
        {
            r.WrappedKey = await wrapper.WrapAsync(newKeyId, dataKey, ct);
            r.KeyId = newKeyId;
            return true;
        }
        finally { CryptographicOperations.ZeroMemory(dataKey); }
    }

    // The row id and field name go in as "associated data": a salary copied into another row, or into the PAN
    // column, fails to decrypt instead of quietly showing someone else's number.
    private static byte[] Seal(byte[] key, int employeeId, string field, string plaintext)
    {
        var data = Encoding.UTF8.GetBytes(plaintext);
        var output = new byte[NonceSize + TagSize + data.Length];
        var nonce = output.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, data, output.AsSpan(NonceSize + TagSize), output.AsSpan(NonceSize, TagSize), Aad(employeeId, field));
        return output;
    }

    private static string Open(byte[] key, int employeeId, string field, byte[] sealedBytes)
    {
        var plain = new byte[sealedBytes.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(sealedBytes.AsSpan(0, NonceSize), sealedBytes.AsSpan(NonceSize + TagSize),
            sealedBytes.AsSpan(NonceSize, TagSize), plain, Aad(employeeId, field));
        return Encoding.UTF8.GetString(plain);
    }

    private static byte[] Aad(int employeeId, string field) => Encoding.UTF8.GetBytes($"securehr:{employeeId}:{field}");
}
