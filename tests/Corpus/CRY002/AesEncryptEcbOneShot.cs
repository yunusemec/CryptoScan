using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.AesEncryptEcbOneShot
{
    public static class OneShotCipher
    {
        public static byte[] Seal(byte[] key, byte[] plaintext)
        {
            using Aes aes = Aes.Create();
            aes.Key = key;
            // EXPECT: CRY002
            return aes.EncryptEcb(plaintext, PaddingMode.PKCS7);
        }
    }
}
