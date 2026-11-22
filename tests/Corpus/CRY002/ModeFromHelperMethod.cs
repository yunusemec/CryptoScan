using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.ModeFromHelperMethod
{
    public sealed class CacheEntryCipher
    {
        private readonly byte[] _key;

        public CacheEntryCipher(byte[] key) => _key = key;

        public byte[] Encrypt(byte[] data)
        {
            using SymmetricAlgorithm algo = Aes.Create();
            algo.Key = _key;
            // The mode is not visible here; it comes from ResolveMode().
            algo.Mode = ResolveMode(data.Length);
            using ICryptoTransform enc = algo.CreateEncryptor();
            return enc.TransformFinalBlock(data, 0, data.Length);
        }

        private static CipherMode ResolveMode(int length)
        {
            // "Small entries don't need an IV" - wrong.
            if (length <= 64)
            {
                // EXPECT: CRY002
                return CipherMode.ECB;
            }
            return CipherMode.CBC;
        }
    }
}
