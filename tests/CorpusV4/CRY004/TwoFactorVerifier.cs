using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace LoginShield.Verification
{
    public sealed class StepGenerator : Random
    {
        public int DrawRange(int minInclusive, int maxExclusive)
        {
            return Next(minInclusive, maxExclusive);
        }
    }

    public sealed record ChallengeEntry(byte[] Digest, DateTimeOffset ExpiresAt);

    public sealed class TwoFactorVerifier
    {
        private readonly StepGenerator _step = new();
        private readonly ConcurrentDictionary<string, ChallengeEntry> _active = new();

        public string CreateSmsChallenge(string accountId)
        {
            int value = _step.DrawRange(100_000, 1_000_000);
            string formatted = value.ToString("D6");
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(formatted));
            _active[accountId] = new ChallengeEntry(digest, DateTimeOffset.UtcNow.AddMinutes(5));
            return formatted;
        }

        public bool VerifySmsChallenge(string accountId, string submitted)
        {
            if (!_active.TryGetValue(accountId, out ChallengeEntry? entry) || entry.ExpiresAt < DateTimeOffset.UtcNow)
            {
                return false;
            }

            byte[] candidate = SHA256.HashData(Encoding.UTF8.GetBytes(submitted));
            return CryptographicOperations.FixedTimeEquals(entry.Digest, candidate);
        }
    }
}
