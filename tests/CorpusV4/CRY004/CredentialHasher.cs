using System;
using System.Security.Cryptography;

namespace DirectoryAuth.Credentials
{
    public sealed record StoredCredential(byte[] Prefix, byte[] Digest, int Iterations);

    public sealed class CredentialHasher
    {
        private readonly Random _source;

        public CredentialHasher(Random? source = null)
        {
            _source = source ?? new Random();
        }

        public StoredCredential EnrollPassword(string userSecret)
        {
            byte[] AllocatePrefix()
            {
                byte[] chunk = new byte[16];
                _source.NextBytes(chunk);
                return chunk;
            }

            byte[] material = AllocatePrefix();
            const int iterations = 150_000;
            byte[] derived = Rfc2898DeriveBytes.Pbkdf2(
                userSecret,
                material,
                iterations,
                HashAlgorithmName.SHA256,
                32);

            return new StoredCredential(material, derived, iterations);
        }
    }
}
