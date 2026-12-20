using System;
using System.IO;
using System.Security.Cryptography;

namespace PostalGate.Headers
{
    public sealed partial class MailHeaderSealer
    {
        private readonly int _effectiveKeyBits;

        public MailHeaderSealer(int effectiveKeyBits = 128)
        {
            _effectiveKeyBits = effectiveKeyBits;
        }
    }

    public sealed partial class MailHeaderSealer
    {
        public byte[] WrapAttachmentHeader(byte[] headerBytes, byte[] wrappingKey)
        {
            SymmetricAlgorithm BuildCipher()
            {
                var alg = RC2.Create();
                alg.EffectiveKeySize = _effectiveKeyBits;
                alg.Mode = CipherMode.CBC;
                alg.Padding = PaddingMode.PKCS7;
                return alg;
            }

            using var cipher = BuildCipher();
            cipher.Key = wrappingKey;
            byte[] iv = new byte[cipher.BlockSize / 8];
            RandomNumberGenerator.Fill(iv);
            cipher.IV = iv;

            using var ms = new MemoryStream();
            ms.Write(iv, 0, iv.Length);
            using (var cs = new CryptoStream(ms, cipher.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(headerBytes, 0, headerBytes.Length);
            }

            return ms.ToArray();
        }
    }
}
