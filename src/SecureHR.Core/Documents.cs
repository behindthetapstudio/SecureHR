using Azure.Core;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;

namespace SecureHR.Core;

/// <summary>Private HR files: offer letters, payslips, ID proofs. Never public, never a guessable name.</summary>
public interface IDocumentStore
{
    Task SaveAsync(string blobName, Stream content, string contentType, CancellationToken ct = default);
    Task<Stream?> OpenReadAsync(string blobName, CancellationToken ct = default);
    Task DeleteAsync(string blobName, CancellationToken ct = default);
}

/// <summary>
/// Blob Storage with shared keys switched off and public network access disabled (episodes 11 and 13). The API reaches
/// it over a private endpoint with its managed identity, checks who's asking, and streams the file through itself.
/// </summary>
public sealed class BlobDocumentStore(Uri serviceUri, TokenCredential credential, string container = "hr-documents") : IDocumentStore
{
    private readonly BlobContainerClient client = new BlobServiceClient(serviceUri, credential).GetBlobContainerClient(container);

    public async Task SaveAsync(string blobName, Stream content, string contentType, CancellationToken ct = default) =>
        await client.GetBlobClient(blobName).UploadAsync(content,
            new BlobUploadOptions { HttpHeaders = new BlobHttpHeaders { ContentType = contentType } }, ct);

    public async Task<Stream?> OpenReadAsync(string blobName, CancellationToken ct = default)
    {
        var blob = client.GetBlobClient(blobName);
        return await blob.ExistsAsync(ct) ? await blob.OpenReadAsync(cancellationToken: ct) : null;
    }

    public Task DeleteAsync(string blobName, CancellationToken ct = default) =>
        client.GetBlobClient(blobName).DeleteIfExistsAsync(cancellationToken: ct);
}

public sealed class LocalDocumentStore(string dataFolder) : IDocumentStore
{
    private readonly string folder = Directory.CreateDirectory(Path.Combine(dataFolder, "documents")).FullName;

    private string PathFor(string blobName) =>
        Path.Combine(folder, Path.GetFileName(blobName));   // GetFileName: a name can never climb out of the folder

    public async Task SaveAsync(string blobName, Stream content, string contentType, CancellationToken ct = default)
    {
        await using var f = File.Create(PathFor(blobName));
        await content.CopyToAsync(f, ct);
    }

    public Task<Stream?> OpenReadAsync(string blobName, CancellationToken ct = default) =>
        Task.FromResult<Stream?>(File.Exists(PathFor(blobName)) ? File.OpenRead(PathFor(blobName)) : null);

    public Task DeleteAsync(string blobName, CancellationToken ct = default)
    {
        File.Delete(PathFor(blobName));
        return Task.CompletedTask;
    }
}

/// <summary>Uploads are checked by what the bytes are, not by what the file name claims.</summary>
public static class UploadRules
{
    public const long MaxBytes = 5 * 1024 * 1024;

    private static readonly (string Type, byte[] Magic)[] Allowed =
    [
        ("application/pdf", "%PDF"u8.ToArray()),
        ("image/png", [0x89, 0x50, 0x4E, 0x47]),
        ("image/jpeg", [0xFF, 0xD8, 0xFF]),
    ];

    /// <summary>Returns the real content type, or null when the file isn't a PDF, PNG or JPEG.</summary>
    public static string? Sniff(ReadOnlySpan<byte> head)
    {
        foreach (var (type, magic) in Allowed)
            if (head.StartsWith(magic)) return type;
        return null;
    }
}
