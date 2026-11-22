// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Woodgrove.Secrets.Rotation;

public enum CredentialKind { DatabasePassword, ApiKey, EncryptionKey, LegacyTripleDesKey }

public sealed record CredentialVersion(string Name, int Version, CredentialKind Kind, DateTimeOffset CreatedAt, DateTimeOffset? RetiredAt = null);

public interface ISecretBackend
{
    Task StoreAsync(string name, int version, byte[] protectedValue, CancellationToken ct);
    Task<IReadOnlyList<CredentialVersion>> VersionsAsync(string name, CancellationToken ct);
    Task RetireAsync(string name, int version, CancellationToken ct);
}

public interface IWrappingKeyProvider
{
    byte[] EncryptionKey { get; }
    byte[] MacKey { get; }
}

internal static class SecretGenerator
{
    private const string PasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_.~";

    public static byte[] Create(CredentialKind kind) => kind switch
    {
        CredentialKind.DatabasePassword => Encoding.ASCII.GetBytes(RandomNumberGenerator.GetString(PasswordAlphabet, 32)),
        CredentialKind.ApiKey => Encoding.ASCII.GetBytes("wg_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant()),
        CredentialKind.EncryptionKey => RandomNumberGenerator.GetBytes(32),
        CredentialKind.LegacyTripleDesKey => throw new NotSupportedException("3DES keys are no longer issued; migrate the consumer to AES-256."),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };
}

internal sealed class EnvelopeProtector
{
    private const int IvSize = 16, MacSize = 32;
    private readonly IWrappingKeyProvider _keys;

    public EnvelopeProtector(IWrappingKeyProvider keys) => _keys = keys;

    // Encrypt-then-MAC: AES-256-CBC with a fresh IV, HMAC-SHA256 over IV || ciphertext.
    public byte[] Protect(ReadOnlySpan<byte> secret)
    {
        using Aes aes = Aes.Create();
        aes.Key = _keys.EncryptionKey;
        aes.GenerateIV();
        byte[] body = aes.EncryptCbc(secret, aes.IV);
        byte[] ivAndBody = [.. aes.IV, .. body];
        byte[] mac = HMACSHA256.HashData(_keys.MacKey, ivAndBody);
        return [.. ivAndBody, .. mac];
    }

    public byte[] Unprotect(ReadOnlySpan<byte> envelope)
    {
        ReadOnlySpan<byte> ivAndBody = envelope[..^MacSize];
        Span<byte> expected = stackalloc byte[MacSize];
        HMACSHA256.HashData(_keys.MacKey, ivAndBody, expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, envelope[^MacSize..]))
            throw new CryptographicException("Envelope MAC mismatch.");
        using Aes aes = Aes.Create();
        aes.Key = _keys.EncryptionKey;
        return aes.DecryptCbc(ivAndBody[IvSize..], ivAndBody[..IvSize]);
    }
}

public sealed class CredentialRotationService
{
    private readonly ISecretBackend _backend;
    private readonly EnvelopeProtector _protector;
    private readonly TimeSpan _overlap;

    public CredentialRotationService(ISecretBackend backend, IWrappingKeyProvider keys, TimeSpan? overlap = null)
    {
        _backend = backend;
        _protector = new EnvelopeProtector(keys);
        _overlap = overlap ?? TimeSpan.FromHours(24);
    }

    public async Task<CredentialVersion> RotateAsync(string name, CredentialKind kind, CancellationToken ct = default)
    {
        IReadOnlyList<CredentialVersion> versions = await _backend.VersionsAsync(name, ct).ConfigureAwait(false);
        int next = versions.Count == 0 ? 1 : versions.Max(v => v.Version) + 1;
        byte[] secret = SecretGenerator.Create(kind);
        try
        {
            await _backend.StoreAsync(name, next, _protector.Protect(secret), ct).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
        return new CredentialVersion(name, next, kind, DateTimeOffset.UtcNow);
    }

    public async Task<int> RetireExpiredAsync(string name, DateTimeOffset now, CancellationToken ct = default)
    {
        List<CredentialVersion> active = (await _backend.VersionsAsync(name, ct).ConfigureAwait(false))
            .Where(v => v.RetiredAt is null)
            .OrderByDescending(v => v.Version)
            .ToList();

        int retired = 0;
        foreach (CredentialVersion old in active.Skip(1).Where(v => now - v.CreatedAt > _overlap))
        {
            await _backend.RetireAsync(name, old.Version, ct).ConfigureAwait(false);
            retired++;
        }
        return retired;
    }
}
