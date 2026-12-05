using System;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry003.ArchivePasswordProtectorNs
{
    public sealed record ArchiveProtectionOptions
    {
        public int Iterations { get; init; } = 310_000;
        public int KeyBytes { get; init; } = 32;
        // EXPECT: CRY003
        public string Salt { get; init; } = "contoso-archive-salt";
    }

    public sealed class ArchivePasswordProtector
    {
        private readonly ArchiveProtectionOptions _options;

        public ArchivePasswordProtector(ArchiveProtectionOptions? options = null) =>
            _options = options ?? new ArchiveProtectionOptions();

        private byte[] DeriveKey(string password) => Rfc2898DeriveBytes.Pbkdf2(
            password,
            Encoding.UTF8.GetBytes(_options.Salt),
            _options.Iterations,
            HashAlgorithmName.SHA256,
            _options.KeyBytes);

        public byte[] Protect(string password, byte[] archive)
        {
            using var aes = Aes.Create();
            aes.Key = DeriveKey(password);
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] body = aes.EncryptCbc(archive, iv);
            byte[] result = new byte[iv.Length + body.Length];
            Buffer.BlockCopy(iv, 0, result, 0, iv.Length);
            Buffer.BlockCopy(body, 0, result, iv.Length, body.Length);
            return result;
        }
    }
}
