using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry003.KeyDerivedFromConstField
{
    public sealed class LicenseVault
    {
        // The literal sits far from where the key is used and is "laundered"
        // through SHA-256, so the assignment site looks like a derived key.
        // EXPECT: CRY003
        private const string MasterSecret = "Acme-License-Master-2024!";

        private static byte[] DeriveKey() =>
            SHA256.HashData(Encoding.UTF8.GetBytes(MasterSecret));

        public byte[] Unlock(byte[] blob, byte[] iv)
        {
            using Aes aes = Aes.Create();
            aes.Key = DeriveKey();
            aes.IV = iv;
            using ICryptoTransform dec = aes.CreateDecryptor();
            return dec.TransformFinalBlock(blob, 0, blob.Length);
        }
    }
}
