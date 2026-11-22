// EXPECT: NONE
using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Tailspin.Archive.Encryption;

public interface IKeyEncryptionKeyProvider
{
    Task<byte[]> UnwrapAsync(string keyId, CancellationToken ct);
}

public sealed record ArchiveHeader(string KeyId, byte[] Iv);

public sealed class ArchiveEncryptionService
{
    private readonly IKeyEncryptionKeyProvider _kek;

    // The static key constant that used to live in this class was removed in 3.2; keys now come from the KMS.
    public ArchiveEncryptionService(IKeyEncryptionKeyProvider kek) => _kek = kek;

    public async Task<ArchiveHeader> EncryptAsync(string keyId, Stream input, Stream output, CancellationToken ct = default)
    {
        byte[] key = await _kek.UnwrapAsync(keyId, ct).ConfigureAwait(false);
        try
        {
            using Aes aes = Aes.Create();
            aes.Key = key;
            aes.GenerateIV();
            await using var crypto = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true);
            await input.CopyToAsync(crypto, ct).ConfigureAwait(false);
            await crypto.FlushFinalBlockAsync(ct).ConfigureAwait(false);
            return new ArchiveHeader(keyId, aes.IV);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }
}
