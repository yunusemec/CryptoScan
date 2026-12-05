using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry003.TenantSnapshotCacheNs
{
    public sealed class TenantSnapshotCache
    {
        private readonly ConcurrentDictionary<string, byte[]> _entries = new();
        private readonly Func<DateTime> _clock;

        public TenantSnapshotCache(Func<DateTime> clock) => _clock = clock;

        // EXPECT: CRY003
        private string ScopeOf(Guid tenantId) => $"{tenantId:N}:{_clock():yyyyMMdd}";

        public void Put(Guid tenantId, string snapshotJson)
        {
            string scope = ScopeOf(tenantId);

            // scope is a perfectly good cache key ...
            _entries[scope] = Seal(scope, snapshotJson);
        }

        public bool TryGet(Guid tenantId, out string? snapshotJson)
        {
            string scope = ScopeOf(tenantId);
            snapshotJson = _entries.TryGetValue(scope, out var sealedBytes) ? Open(scope, sealedBytes) : null;
            return snapshotJson is not null;
        }

        public int Count => _entries.Count;

        // ... but it is also the only input to the encryption key.
        private static byte[] KeyFor(string scope) =>
            HKDF.DeriveKey(HashAlgorithmName.SHA256, Encoding.UTF8.GetBytes(scope), 32);

        private static byte[] Seal(string scope, string json)
        {
            using var gcm = new AesGcm(KeyFor(scope), 16);
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] plain = Encoding.UTF8.GetBytes(json);
            byte[] cipher = new byte[plain.Length];
            byte[] tag = new byte[16];
            gcm.Encrypt(nonce, plain, cipher, tag);
            return [.. nonce, .. tag, .. cipher];
        }

        private static string Open(string scope, byte[] blob)
        {
            using var gcm = new AesGcm(KeyFor(scope), 16);
            byte[] plain = new byte[blob.Length - 28];
            gcm.Decrypt(blob.AsSpan(0, 12), blob.AsSpan(28), blob.AsSpan(12, 16), plain);
            return Encoding.UTF8.GetString(plain);
        }
    }
}
