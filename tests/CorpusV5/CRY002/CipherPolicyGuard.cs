using System;
using System.Security.Cryptography;

namespace Fabrikam.Compliance.Guards;

public sealed class CipherPolicyGuard
{
    public static void ValidateMode(CipherMode mode)
    {
        if (mode == CipherMode.ECB)
        {
            throw new NotSupportedException("Electronic codebook mode is disallowed by compliance policy.");
        }
    }

    public byte[] EncryptWithPolicy(byte[] key, byte[] iv, byte[] plaintext, CipherMode mode = CipherMode.CBC)
    {
        ValidateMode(mode);

        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = mode;
        aes.Padding = PaddingMode.PKCS7;

        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    }
}
