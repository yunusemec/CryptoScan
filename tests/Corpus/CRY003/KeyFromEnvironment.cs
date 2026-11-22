// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry003.KeyFromEnvironment
{
    public static class DataKeyLoader
    {
        // This constant is the NAME of the environment variable, not key material.
        private const string KeyEnvVarName = "APP_DATA_KEY_B64";

        // Never hardcode the key here (e.g. "q83vEjRWeJCrze8SNFZ4kA==") - load it.
        public static byte[] LoadKey()
        {
            string encoded = Environment.GetEnvironmentVariable(KeyEnvVarName)
                ?? throw new InvalidOperationException(KeyEnvVarName + " is not set.");
            byte[] key = Convert.FromBase64String(encoded);
            if (key.Length != 32)
            {
                throw new CryptographicException("Expected a 256-bit key.");
            }
            return key;
        }

        public static byte[] Encrypt(byte[] data)
        {
            using Aes aes = Aes.Create();
            aes.Key = LoadKey();
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] body = aes.EncryptCbc(data, iv);
            byte[] output = new byte[iv.Length + body.Length];
            iv.CopyTo(output, 0);
            body.CopyTo(output, iv.Length);
            return output;
        }
    }
}
