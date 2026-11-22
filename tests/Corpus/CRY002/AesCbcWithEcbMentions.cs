// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.AesCbcWithEcbMentions
{
    public static class CbcEncryptor
    {
        // History: this used to call EncryptEcb(...) with CipherMode.ECB.
        // ECB leaks plaintext patterns, so it was replaced with CBC + random IV.
        public static byte[] Encrypt(byte[] key, byte[] data)
        {
            using Aes aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.CBC;
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] ecbFreeCipherText = aes.EncryptCbc(data, iv, PaddingMode.PKCS7);

            byte[] output = new byte[iv.Length + ecbFreeCipherText.Length];
            iv.CopyTo(output, 0);
            ecbFreeCipherText.CopyTo(output, iv.Length);
            return output;
        }

        public static string Describe() => "AES-256-CBC (not ECB)";
    }
}
