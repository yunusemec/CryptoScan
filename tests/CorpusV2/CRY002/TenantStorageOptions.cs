using System;
using System.IO;
using System.Security.Cryptography;

namespace Fabrikam.Tenancy.Storage;

public sealed record CipherProfile(CipherMode Mode, PaddingMode Padding, int KeySizeBits)
{
    public static CipherProfile Default { get; } = new(CipherMode.CBC, PaddingMode.PKCS7, 256);

    // EXPECT: CRY002
    public static CipherProfile Interop { get; } = new(CipherMode.ECB, PaddingMode.PKCS7, 128);
}

public sealed class TenantStorageOptions
{
    public string TenantId { get; init; } = "";
    public bool UseInteropFormat { get; init; }
    public CipherProfile Profile => UseInteropFormat ? CipherProfile.Interop : CipherProfile.Default;
}

public interface ITenantKeyStore
{
    byte[] KeyFor(string tenantId, int bits);
}

public sealed class TenantBlobWriter
{
    private readonly TenantStorageOptions _options;
    private readonly ITenantKeyStore _keys;

    public TenantBlobWriter(TenantStorageOptions options, ITenantKeyStore keys) =>
        (_options, _keys) = (options, keys);

    public void Write(Stream destination, byte[] content)
    {
        CipherProfile profile = _options.Profile;
        using Aes aes = Aes.Create();
        aes.KeySize = profile.KeySizeBits;
        aes.Key = _keys.KeyFor(_options.TenantId, profile.KeySizeBits);
        aes.Mode = profile.Mode;
        aes.Padding = profile.Padding;
        aes.GenerateIV();
        destination.Write(aes.IV);
        using var crypto = new CryptoStream(destination, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true);
        crypto.Write(content);
    }
}
