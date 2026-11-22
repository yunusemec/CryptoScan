// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry004.SecureSaltAndIv
{
    public static class PasswordBasedEncryption
    {
        // "random salt", "random IV", "randomKey": all from RandomNumberGenerator.
        public static byte[] Encrypt(string password, byte[] data)
        {
            byte[] randomSalt = RandomNumberGenerator.GetBytes(16);
            byte[] randomIv = new byte[16];
            RandomNumberGenerator.Fill(randomIv);
            byte[] randomKey = Rfc2898DeriveBytes.Pbkdf2(password, randomSalt, 210_000, HashAlgorithmName.SHA256, 32);

            using Aes aes = Aes.Create();
            aes.Key = randomKey;
            byte[] body = aes.EncryptCbc(data, randomIv);

            byte[] output = new byte[randomSalt.Length + randomIv.Length + body.Length];
            randomSalt.CopyTo(output, 0);
            randomIv.CopyTo(output, 16);
            body.CopyTo(output, 32);
            return output;
        }

        public static int RandomPin() => RandomNumberGenerator.GetInt32(0, 1_000_000);
    }
}
