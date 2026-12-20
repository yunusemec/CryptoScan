using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Northwind.Archival.Ciphers;

public enum ArchiveFormat
{
    TapeV1,
    TapeV2
}

public sealed class ArchiveCipherFactory
{
    public SymmetricAlgorithm CreateCipher(ArchiveFormat format, byte[] key, byte[] iv)
    {
        SymmetricAlgorithm cipher = format switch
        {
            ArchiveFormat.TapeV1 => DES.Create(),
            ArchiveFormat.TapeV2 => RC2.Create(),
            _ => throw new ArgumentOutOfRangeException(nameof(format))
        };

        cipher.Mode = CipherMode.CBC;
        cipher.Padding = PaddingMode.PKCS7;
        cipher.Key = key;
        cipher.IV = iv;
        return cipher;
    }

    public async Task<byte[]> EncryptEntryAsync(
        ArchiveFormat format,
        byte[] key,
        byte[] iv,
        Stream source,
        CancellationToken cancellationToken)
    {
        using SymmetricAlgorithm cipher = CreateCipher(format, key, iv);
        using var output = new MemoryStream();
        using var cryptoStream = new CryptoStream(output, cipher.CreateEncryptor(), CryptoStreamMode.Write);
        await source.CopyToAsync(cryptoStream, cancellationToken).ConfigureAwait(false);
        await cryptoStream.FlushFinalBlockAsync(cancellationToken).ConfigureAwait(false);
        return output.ToArray();
    }
}
