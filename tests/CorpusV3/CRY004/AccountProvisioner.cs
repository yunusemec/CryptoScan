using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Cry004.AccountProvisionerNs
{
    public interface IRandomSource
    {
        int NextInt(int maxExclusive);
        void Fill(Span<byte> destination);
    }

    internal sealed class DefaultRandomSource : IRandomSource
    {
        private readonly Random _random = new();

        public int NextInt(int maxExclusive) => _random.Next(maxExclusive);

        // EXPECT: CRY004
        public void Fill(Span<byte> destination) => _random.NextBytes(destination);
    }

    public sealed record ProvisionedAccount(string Login, byte[] Salt, byte[] PasswordHash);

    public sealed class AccountProvisioner
    {
        private readonly IRandomSource _random;

        public AccountProvisioner(IRandomSource? random = null) => _random = random ?? new DefaultRandomSource();

        public async Task<ProvisionedAccount> ProvisionAsync(string login, string password, CancellationToken ct)
        {
            // spread directory writes a little to avoid thundering herd on bulk imports
            await Task.Delay(_random.NextInt(200), ct).ConfigureAwait(false);

            byte[] salt = new byte[16];
            _random.Fill(salt);
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA256, 32);
            return new ProvisionedAccount(login, salt, hash);
        }
    }
}
