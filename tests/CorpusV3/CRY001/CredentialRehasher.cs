using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry001.CredentialRehasherNs
{
    public sealed record StoredCredential(string UserName, byte[] Salt, byte[] Hash, int Iterations);

    public sealed class Pbkdf2Settings
    {
        public int Iterations { get; init; } = 210_000;
        public int OutputLength { get; init; } = 32;
        public HashAlgorithmName Prf { get; init; } = HashAlgorithmName.SHA256;
    }

    public sealed class CredentialRehasher
    {
        // Accounts created before the 2019 migration were hashed with this PRF.
        // EXPECT: CRY001
        private static readonly HashAlgorithmName LegacyPrf = HashAlgorithmName.SHA1;

        private readonly Pbkdf2Settings _settings;

        public CredentialRehasher(Pbkdf2Settings settings) => _settings = settings;

        public bool VerifyLegacy(StoredCredential credential, string password)
        {
            byte[] candidate = Rfc2898DeriveBytes.Pbkdf2(
                password, credential.Salt, credential.Iterations, LegacyPrf, credential.Hash.Length);
            return CryptographicOperations.FixedTimeEquals(candidate, credential.Hash);
        }

        public StoredCredential Upgrade(StoredCredential credential, string password)
        {
            if (!VerifyLegacy(credential, password))
                throw new UnauthorizedAccessException("Password mismatch.");

            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
                password, salt, _settings.Iterations, _settings.Prf, _settings.OutputLength);
            return credential with { Salt = salt, Hash = hash, Iterations = _settings.Iterations };
        }
    }
}
