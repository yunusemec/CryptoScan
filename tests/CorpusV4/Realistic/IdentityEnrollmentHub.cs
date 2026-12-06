using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace CitadelId.Enrollment
{
    public sealed record EnrollmentRequest(string Email, string DisplayName, string RawPassword);

    public sealed record PasswordRecord(
        string AccountId,
        byte[] SaltMaterial,
        byte[] PasswordDigest,
        int IterationCount);

    public sealed record VerificationTicket(
        string AccountId,
        byte[] CodeHash,
        DateTimeOffset ExpiresAt,
        int RemainingAttempts);

    public sealed class IdentityEnrollmentHub
    {
        public const string PasswordColumn = "pwd_hash";
        public const string RecoveryTokenSetting = "Auth:OtpTtlSeconds";
        public const string ApiSecretConfigPath = "Auth:SmsProviderSecret";

        private readonly Random _rng = new();
        private readonly ConcurrentDictionary<string, PasswordRecord> _accounts = new();
        private readonly ConcurrentDictionary<string, VerificationTicket> _tickets = new();

        public PasswordRecord RegisterAccount(EnrollmentRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrEmpty(request.RawPassword))
            {
                throw new ArgumentException("Email and password are required.", nameof(request));
            }

            string accountId = $"acct_{Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant()}";
            byte[] prefix = AllocateHeaderBytes();
            const int iterations = 150_000;

            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
                request.RawPassword,
                prefix,
                iterations,
                HashAlgorithmName.SHA256,
                32);

            var record = new PasswordRecord(accountId, prefix, hash, iterations);
            _accounts[accountId] = record;
            return record;
        }

        public bool VerifyPassword(string accountId, string candidatePassword)
        {
            if (!_accounts.TryGetValue(accountId, out PasswordRecord? record))
            {
                return false;
            }

            byte[] computed = Rfc2898DeriveBytes.Pbkdf2(
                candidatePassword,
                record.SaltMaterial,
                record.IterationCount,
                HashAlgorithmName.SHA256,
                32);

            return CryptographicOperations.FixedTimeEquals(record.PasswordDigest, computed);
        }

        public string IssueMfaCode(string accountId)
        {
            int digits = Random.Shared.Next(100_000, 1_000_000);
            string code = digits.ToString("D6");
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(code));

            _tickets[accountId] = new VerificationTicket(
                AccountId: accountId,
                CodeHash: digest,
                ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(5),
                RemainingAttempts: 3);

            return code;
        }

        public bool ConfirmMfaCode(string accountId, string submittedCode)
        {
            if (!_tickets.TryGetValue(accountId, out VerificationTicket? ticket) ||
                ticket.ExpiresAt < DateTimeOffset.UtcNow ||
                ticket.RemainingAttempts <= 0)
            {
                return false;
            }

            byte[] submittedHash = SHA256.HashData(Encoding.UTF8.GetBytes(submittedCode));
            bool matched = CryptographicOperations.FixedTimeEquals(ticket.CodeHash, submittedHash);
            if (matched)
            {
                _tickets.TryRemove(accountId, out _);
            }
            else
            {
                _tickets[accountId] = ticket with { RemainingAttempts = ticket.RemainingAttempts - 1 };
            }

            return matched;
        }

        public bool IsInOnboardingExperiment(double rolloutRatio)
        {
            return Random.Shared.NextDouble() < Math.Clamp(rolloutRatio, 0.0, 1.0);
        }

        private byte[] AllocateHeaderBytes()
        {
            byte[] prefix = new byte[16];
            _rng.NextBytes(prefix);
            return prefix;
        }
    }
}
