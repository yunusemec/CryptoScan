using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Realistic.ApiKeyManagement
{
    public enum ApiKeyScope
    {
        ReadOnly,
        ReadWrite,
        Admin,
    }

    public sealed record ApiKeyRecord(
        string Id,
        string OwnerId,
        string Prefix,
        string SecretHash,
        ApiKeyScope Scope,
        DateTimeOffset CreatedAt,
        DateTimeOffset? RevokedAt = null)
    {
        public bool IsActive => RevokedAt is null;
    }

    public sealed record IssuedApiKey(string Id, string PlainTextKey, ApiKeyScope Scope);

    public interface IApiKeyRepository
    {
        Task SaveAsync(ApiKeyRecord record, CancellationToken ct);
        Task<ApiKeyRecord?> FindByPrefixAsync(string prefix, CancellationToken ct);
        Task<IReadOnlyList<ApiKeyRecord>> ListAsync(string ownerId, CancellationToken ct);
    }

    public sealed class InMemoryApiKeyRepository : IApiKeyRepository
    {
        private readonly ConcurrentDictionary<string, ApiKeyRecord> _byPrefix = new();

        public Task SaveAsync(ApiKeyRecord record, CancellationToken ct)
        {
            _byPrefix[record.Prefix] = record;
            return Task.CompletedTask;
        }

        public Task<ApiKeyRecord?> FindByPrefixAsync(string prefix, CancellationToken ct) =>
            Task.FromResult(_byPrefix.TryGetValue(prefix, out var r) ? r : null);

        public Task<IReadOnlyList<ApiKeyRecord>> ListAsync(string ownerId, CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<ApiKeyRecord>>(_byPrefix.Values.Where(r => r.OwnerId == ownerId).ToList());
    }

    public sealed partial class ApiKeyManager
    {
        private const string Alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        private readonly IApiKeyRepository _repository;
        private readonly Random _random = new();

        public ApiKeyManager(IApiKeyRepository repository) => _repository = repository;

        public async Task<IssuedApiKey> IssueAsync(string ownerId, ApiKeyScope scope, CancellationToken ct = default)
        {
            string prefix = "pk_" + RandomChars(8);
            string secret = RandomChars(32);
            string plain = $"{prefix}.{secret}";

            var record = new ApiKeyRecord(
                Id: Guid.NewGuid().ToString("N"),
                OwnerId: ownerId,
                Prefix: prefix,
                SecretHash: HashSecret(secret),
                Scope: scope,
                CreatedAt: DateTimeOffset.UtcNow);

            await _repository.SaveAsync(record, ct).ConfigureAwait(false);
            return new IssuedApiKey(record.Id, plain, scope);
        }

        private string RandomChars(int length)
        {
            var sb = new StringBuilder(length);
            for (int i = 0; i < length; i++)
                // EXPECT: CRY004
                sb.Append(Alphabet[_random.Next(Alphabet.Length)]);
            return sb.ToString();
        }
    }

    public sealed partial class ApiKeyManager
    {
        public async Task<ApiKeyRecord?> AuthenticateAsync(string presentedKey, CancellationToken ct = default)
        {
            int dot = presentedKey.IndexOf('.');
            if (dot <= 0)
                return null;

            ApiKeyRecord? record = await _repository.FindByPrefixAsync(presentedKey[..dot], ct).ConfigureAwait(false);
            if (record is not { IsActive: true })
                return null;

            byte[] expected = Convert.FromHexString(record.SecretHash);
            byte[] actual = Convert.FromHexString(HashSecret(presentedKey[(dot + 1)..]));
            return CryptographicOperations.FixedTimeEquals(expected, actual) ? record : null;
        }

        private static string HashSecret(string secret)
        {
            // EXPECT: CRY001
            using var sha = SHA1.Create();
            return Convert.ToHexString(sha.ComputeHash(Encoding.UTF8.GetBytes(secret)));
        }
    }
}
