// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry002.PayloadCompatCipherNs
{
    public static class PayloadCompatCipher
    {
        /// <summary>
        /// Kept under its old public name so that plugins compiled against v2 keep working.
        /// Despite the name it no longer uses ECB; the IV is prepended to the output.
        /// </summary>
        public static byte[] EncryptEcbCompat(byte[] key, byte[] plaintext)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            byte[] iv = RandomNumberGenerator.GetBytes(aes.BlockSize / 8);
            byte[] body = aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);

            byte[] result = new byte[iv.Length + body.Length];
            iv.CopyTo(result, 0);
            body.CopyTo(result, iv.Length);
            return result;
        }

        public static byte[] DecryptEcbCompat(byte[] key, byte[] payload)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            int ivLen = aes.BlockSize / 8;
            return aes.DecryptCbc(payload.AsSpan(ivLen), payload.AsSpan(0, ivLen), PaddingMode.PKCS7);
        }
    }
}
