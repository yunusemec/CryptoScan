using System;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Tenancy.Keys;

public sealed class TenantKeyResolver
{
    public (byte[] Nonce, byte[] Ciphertext, byte[] Tag) EncryptTenantBlob(
        string tenantId,
        string region,
        ReadOnlySpan<byte> plaintext)
    {
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes($"{Environment.MachineName}:{tenantId}:{region}"));
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(key, 16);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
        return (nonce, ciphertext, tag);
    }
}
