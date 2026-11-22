using System;
using System.Security.Cryptography;

namespace Corpus.Cry004.RandomNextBytesAesKey
{
    public static class SessionKeyFactory
    {
        public static Aes CreateSessionCipher()
        {
            byte[] key = new byte[32];
            // EXPECT: CRY004
            new Random().NextBytes(key);
            Aes aes = Aes.Create();
            aes.Key = key;
            aes.GenerateIV();
            return aes;
        }
    }
}
