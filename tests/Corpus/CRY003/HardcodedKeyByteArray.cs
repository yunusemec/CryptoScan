using System;
using System.Security.Cryptography;

namespace Corpus.Cry003.HardcodedKeyByteArray
{
    public static class ConfigEncryptor
    {
        public static byte[] Encrypt(byte[] data)
        {
            using Aes aes = Aes.Create();
            // EXPECT: CRY003
            aes.Key = new byte[] { 0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C };
            aes.GenerateIV();
            using ICryptoTransform enc = aes.CreateEncryptor();
            byte[] body = enc.TransformFinalBlock(data, 0, data.Length);
            byte[] output = new byte[aes.IV.Length + body.Length];
            aes.IV.CopyTo(output, 0);
            body.CopyTo(output, aes.IV.Length);
            return output;
        }
    }
}
