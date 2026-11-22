using System;
using System.Security.Cryptography;
using Mode = System.Security.Cryptography.CipherMode;
using Pad = System.Security.Cryptography.PaddingMode;

namespace Corpus.Cry002.AliasedModeAndOneShotDecrypt
{
    public static class MessageCodec
    {
        public static ICryptoTransform CreateDecryptor(SymmetricAlgorithm algo, byte[] key)
        {
            algo.Key = key;
            // EXPECT: CRY002
            algo.Mode = Mode.ECB;
            return algo.CreateDecryptor();
        }

        public static byte[] DecryptSpan(Aes aes, ReadOnlySpan<byte> cipherText)
        {
            byte[] output = new byte[cipherText.Length];
            // EXPECT: CRY002
            int written = aes.DecryptEcb(cipherText, output, Pad.PKCS7);
            Array.Resize(ref output, written);
            return output;
        }
    }
}
