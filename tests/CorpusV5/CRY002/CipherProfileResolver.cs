using System;
using System.Security.Cryptography;

namespace Fabrikam.Policy.Profiles;

public enum ProfileTier
{
    Compact,
    Standard,
    Streaming
}

public sealed record CipherProfile(CipherMode Mode, PaddingMode Padding);

public sealed class CipherProfileResolver
{
    public CipherProfile Resolve(ProfileTier tier) => tier switch
    {
        ProfileTier.Compact => new CipherProfile(CipherMode.ECB, PaddingMode.PKCS7),
        ProfileTier.Standard => new CipherProfile(CipherMode.CBC, PaddingMode.PKCS7),
        ProfileTier.Streaming => new CipherProfile(CipherMode.CFB, PaddingMode.PKCS7),
        _ => throw new ArgumentOutOfRangeException(nameof(tier))
    };

    public byte[] ApplyProfile(ProfileTier tier, byte[] key, byte[]? iv, byte[] payload)
    {
        CipherProfile profile = Resolve(tier);
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = profile.Mode;
        aes.Padding = profile.Padding;
        if (iv is not null)
        {
            aes.IV = iv;
        }

        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(payload, 0, payload.Length);
    }
}
