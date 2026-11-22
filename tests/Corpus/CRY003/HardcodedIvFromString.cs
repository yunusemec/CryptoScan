using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry003.HardcodedIvFromString
{
    public static class CookieCipher
    {
        public static byte[] Encrypt(byte[] key, byte[] cookie)
        {
            using Aes aes = Aes.Create();
            aes.Key = key;
            // EXPECT: CRY003
            aes.IV = Encoding.UTF8.GetBytes("1234567890abcdef");
            using ICryptoTransform enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(cookie, 0, cookie.Length);
        }
    }
}
