using System;
using System.Security.Cryptography;
using Cipher = System.Security.Cryptography.TripleDES;

namespace Corpus.Cry001.AliasedTripleDes
{
    public sealed class LegacyPayloadDecryptor
    {
        private readonly byte[] _key;
        private readonly byte[] _iv;

        public LegacyPayloadDecryptor(byte[] key, byte[] iv)
        {
            _key = key;
            _iv = iv;
        }

        public byte[] Decrypt(byte[] cipherText)
        {
            // EXPECT: CRY001
            using var algo = Cipher.Create();
            algo.Key = _key;
            algo.IV = _iv;
            using ICryptoTransform t = algo.CreateDecryptor();
            return t.TransformFinalBlock(cipherText, 0, cipherText.Length);
        }
    }
}
