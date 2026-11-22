using System;
using System.Linq;
using System.Security.Cryptography;

namespace Corpus.Cry004.SeededRandomLinqIv
{
    public static class StreamHeader
    {
        public static byte[] Encrypt(byte[] key, byte[] data)
        {
            var rnd = new Random(Environment.TickCount);
            // EXPECT: CRY004
            byte[] iv = Enumerable.Range(0, 16).Select(_ => (byte)rnd.Next(256)).ToArray();

            using Aes aes = Aes.Create();
            aes.Key = key;
            byte[] body = aes.EncryptCbc(data, iv);
            return iv.Concat(body).ToArray();
        }
    }
}
