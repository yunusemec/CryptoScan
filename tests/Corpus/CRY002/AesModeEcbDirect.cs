using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.AesModeEcbDirect
{
    public static class BlockEncryptor
    {
        public static byte[] Encrypt(byte[] key, byte[] data)
        {
            using Aes aes = Aes.Create();
            aes.Key = key;
            // EXPECT: CRY002
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.PKCS7;
            using ICryptoTransform enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(data, 0, data.Length);
        }
    }
}
