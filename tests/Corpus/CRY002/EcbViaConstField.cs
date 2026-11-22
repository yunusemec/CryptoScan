using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.EcbViaConstField
{
    public sealed class DeviceTokenCipher
    {
        // EXPECT: CRY002
        private const CipherMode DefaultMode = CipherMode.ECB;

        private readonly byte[] _key;
        private readonly CipherMode _mode;

        public DeviceTokenCipher(byte[] key, CipherMode mode = DefaultMode)
        {
            _key = key;
            _mode = mode;
        }

        public byte[] Decrypt(byte[] cipherText)
        {
            using Aes aes = Aes.Create();
            aes.Key = _key;
            aes.Mode = _mode;
            using ICryptoTransform dec = aes.CreateDecryptor();
            return dec.TransformFinalBlock(cipherText, 0, cipherText.Length);
        }
    }
}
