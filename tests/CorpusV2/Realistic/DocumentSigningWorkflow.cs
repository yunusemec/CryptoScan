// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Contoso.Documents.Signing;

public enum ApprovalState { Draft, PendingApproval, Approved, Rejected }

public sealed record DocumentVersion(string DocumentId, int Version, byte[] ContentDigest, DateTimeOffset UploadedAt);

public sealed record ApprovalStamp(string DocumentId, int Version, string Approver, string KeyId, string Mac, DateTimeOffset At);

public interface ITenantKeyService
{
    // Returns the tenant's current HMAC key and its id. Keys live in the HSM-backed KMS.
    Task<(string KeyId, byte[] Key)> CurrentAsync(string tenantId, CancellationToken ct);
    Task<byte[]> ByIdAsync(string tenantId, string keyId, CancellationToken ct);
}

internal static class DigestPolicy
{
    // The old desktop client still announces these. They are rejected, never computed.
    private static readonly HashSet<string> Refused = new(StringComparer.OrdinalIgnoreCase) { "md5", "sha1", "rsa-sha1", "des-mac" };

    public static void EnsureAcceptable(string announcedDigest)
    {
        if (Refused.Contains(announcedDigest))
            throw new CryptographicException($"Digest '{announcedDigest}' is no longer accepted; re-upload with sha256.");
    }

    public static async Task<byte[]> ComputeAsync(Stream content, CancellationToken ct)
    {
        using var sha = SHA256.Create();
        return await sha.ComputeHashAsync(content, ct).ConfigureAwait(false);
    }
}

internal static class StampCodec
{
    public static byte[] CanonicalBytes(string documentId, int version, string approver, byte[] digest, DateTimeOffset at) =>
        Encoding.UTF8.GetBytes(string.Join('\n', documentId, version, approver, Convert.ToHexString(digest), at.ToUnixTimeMilliseconds()));
}

public sealed class DocumentSigningWorkflow
{
    private readonly ITenantKeyService _keys;
    private readonly string _tenantId;
    private readonly Dictionary<(string Id, int Version), ApprovalState> _states = new();
    private readonly Dictionary<(string Id, int Version), DocumentVersion> _versions = new();

    public DocumentSigningWorkflow(ITenantKeyService keys, string tenantId) => (_keys, _tenantId) = (keys, tenantId);

    public async Task<DocumentVersion> UploadAsync(string documentId, Stream content, string announcedDigest = "sha256", CancellationToken ct = default)
    {
        DigestPolicy.EnsureAcceptable(announcedDigest);
        int version = _versions.Keys.Where(k => k.Id == documentId).Select(k => k.Version).DefaultIfEmpty(0).Max() + 1;
        var doc = new DocumentVersion(documentId, version, await DigestPolicy.ComputeAsync(content, ct).ConfigureAwait(false), DateTimeOffset.UtcNow);
        _versions[(documentId, version)] = doc;
        _states[(documentId, version)] = ApprovalState.PendingApproval;
        return doc;
    }

    public async Task<ApprovalStamp> ApproveAsync(string documentId, int version, string approver, CancellationToken ct = default)
    {
        if (!_states.TryGetValue((documentId, version), out var state) || state != ApprovalState.PendingApproval)
            throw new InvalidOperationException($"{documentId} v{version} is not awaiting approval.");

        DocumentVersion doc = _versions[(documentId, version)];
        var (keyId, key) = await _keys.CurrentAsync(_tenantId, ct).ConfigureAwait(false);
        try
        {
            DateTimeOffset at = DateTimeOffset.UtcNow;
            byte[] mac = HMACSHA256.HashData(key, StampCodec.CanonicalBytes(documentId, version, approver, doc.ContentDigest, at));
            _states[(documentId, version)] = ApprovalState.Approved;
            return new ApprovalStamp(documentId, version, approver, keyId, Convert.ToBase64String(mac), at);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public async Task<bool> VerifyAsync(ApprovalStamp stamp, Stream content, CancellationToken ct = default)
    {
        byte[] digest = await DigestPolicy.ComputeAsync(content, ct).ConfigureAwait(false);
        byte[] key = await _keys.ByIdAsync(_tenantId, stamp.KeyId, ct).ConfigureAwait(false);
        try
        {
            byte[] expected = HMACSHA256.HashData(key, StampCodec.CanonicalBytes(stamp.DocumentId, stamp.Version, stamp.Approver, digest, stamp.At));
            return CryptographicOperations.FixedTimeEquals(expected, Convert.FromBase64String(stamp.Mac));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public void Reject(string documentId, int version) => _states[(documentId, version)] = ApprovalState.Rejected;
}
