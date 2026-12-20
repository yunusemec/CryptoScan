using System;
using System.Security.Cryptography;
using System.Text;

namespace WorkspaceSync.Tenants
{
    public sealed record TenantContext(string TenantSlug, string RegionCode);

    public sealed class TenantKeyDeriver
    {
        public byte[] SealTenantSettings(TenantContext context, ReadOnlySpan<byte> settingsJson)
        {
            byte[] BuildMaterial()
            {
                string monthStamp = DateOnly.FromDateTime(DateTime.UtcNow).ToString("yyyy-MM");
                byte[] derived = SHA256.HashData(Encoding.UTF8.GetBytes($"{context.TenantSlug}:{Environment.MachineName}:{monthStamp}"));
                return derived;
            }

            byte[] key = BuildMaterial();
            byte[] nonce = new byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] ciphertext = new byte[settingsJson.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, settingsJson, ciphertext, tag);

            byte[] result = new byte[nonce.Length + tag.Length + ciphertext.Length];
            nonce.CopyTo(result, 0);
            tag.CopyTo(result, nonce.Length);
            ciphertext.CopyTo(result, nonce.Length + tag.Length);
            return result;
        }
    }
}
