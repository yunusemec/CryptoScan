using System;
using System.Security.Cryptography;
using Rng = System.Random;

namespace Corpus.Cry004.AliasedRandomKeyWithEcb
{
    public static class QuickCipher
    {
        private static byte[] MakeKey(Rng r)
        {
            var k = new byte[16];
            // EXPECT: CRY004
            r.NextBytes(k);
            return k;
        }

        public static byte[] Encrypt(byte[] data)
        {
            using var aes = Aes.Create();
            aes.Key = MakeKey(new Rng());
            // EXPECT: CRY002
            return aes.EncryptEcb(data, PaddingMode.PKCS7);
        }
    }
}
