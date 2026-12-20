using System;
using System.IO;
using System.Security.Cryptography;

namespace VaultTokens.Builders
{
    public sealed class TokenSealBuilder
    {
        private int _iterations = 200_000;
        private int _keySizeBytes = 32;

        public TokenSealBuilder WithIterations(int iterations)
        {
            _iterations = iterations;
            return this;
        }

        public TokenSealBuilder WithKeyLength(int bytes)
        {
            _keySizeBytes = bytes;
            return this;
        }

        public TokenSealFactory Build() => new(_iterations, _keySizeBytes);
    }

    public sealed class TokenSealFactory
    {
        private readonly int _iterations;
        private readonly int _keySizeBytes;

        internal TokenSealFactory(int iterations, int keySizeBytes)
        {
            _iterations = iterations;
            _keySizeBytes = keySizeBytes;
        }

        public byte[] Seal(byte[] tokenData, ReadOnlySpan<byte> masterSecret)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] derivedKey = Rfc2898DeriveBytes.Pbkdf2(
                masterSecret,
                salt,
                _iterations,
                HashAlgorithmName.SHA512,
                _keySizeBytes);

            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);

            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = derivedKey;
            aes.IV = iv;

            using var ms = new MemoryStream();
            ms.Write(salt, 0, salt.Length);
            ms.Write(iv, 0, iv.Length);
            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(tokenData, 0, tokenData.Length);
            }

            return ms.ToArray();
        }
    }
}
