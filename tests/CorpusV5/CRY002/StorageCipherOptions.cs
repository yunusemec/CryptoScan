using System;
using System.Security.Cryptography;

namespace Fabrikam.Storage.Options;

public sealed class StorageCipherOptions
{
    public CipherMode Mode { get; init; } = CipherMode.ECB;
    public PaddingMode Padding { get; init; } = PaddingMode.PKCS7;
    public int KeySizeBits { get; init; } = 256;
}

public sealed class StorageCipherService
{
    private readonly StorageCipherOptions _options;

    public StorageCipherService(StorageCipherOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public byte[] ProtectRecord(byte[] key, byte[] data)
    {
        using var aes = Aes.Create();
        aes.KeySize = _options.KeySizeBits;
        aes.Key = key;
        aes.Mode = _options.Mode;
        aes.Padding = _options.Padding;

        using ICryptoTransform transform = aes.CreateEncryptor();
        return transform.TransformFinalBlock(data, 0, data.Length);
    }
}
