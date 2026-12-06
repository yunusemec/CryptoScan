using System;
using System.IO;
using System.Security.Cryptography;

namespace EnterpriseBus.Envelopes
{
    public abstract class SymmetricEnvelopeBase
    {
        protected virtual CipherMode BlockMode => CipherMode.CBC;

        public byte[] Seal(byte[] payload, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = BlockMode;
            aes.Padding = PaddingMode.PKCS7;

            using var ms = new MemoryStream();
            if (aes.Mode == CipherMode.CBC)
            {
                aes.IV = RandomNumberGenerator.GetBytes(16);
                ms.Write(aes.IV, 0, aes.IV.Length);
            }

            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(payload, 0, payload.Length);
            }

            return ms.ToArray();
        }
    }

    public sealed class PolicyEncryptor : SymmetricEnvelopeBase
    {
        protected override CipherMode BlockMode => CipherMode.ECB;
    }
}
