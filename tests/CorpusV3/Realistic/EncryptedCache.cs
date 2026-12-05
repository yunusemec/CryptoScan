// EXPECT: NONE
using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CorpusV3.Realistic.EncryptedCaching
{
    public sealed class EncryptedCacheOptions
    {
        public TimeSpan DefaultTtl { get; set; } = TimeSpan.FromMinutes(10);
        public int MaxEntries { get; set; } = 10_000;

        /// <summary>Base64 data-encryption key, injected from the platform key vault at startup.</summary>
        public string DataKeyBase64 { get; set; } = string.Empty;
    }

    public interface ISystemClock
    {
        DateTimeOffset UtcNow { get; }
    }

    public sealed class SystemClock : ISystemClock
    {
        public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
    }

    internal readonly record struct CacheEntry(byte[] Blob, DateTimeOffset ExpiresAt);

    internal sealed class EntrySealer : IDisposable
    {
        private const int NonceSize = 12;
        private const int TagSize = 16;
        private readonly AesGcm _gcm;

        public EntrySealer(byte[] key)
        {
            if (key.Length != 32)
                throw new ArgumentException("Data key must be 256 bits.", nameof(key));
            _gcm = new AesGcm(key, TagSize);
        }

        public byte[] Seal(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> context)
        {
            byte[] blob = new byte[NonceSize + TagSize + plaintext.Length];
            Span<byte> nonce = blob.AsSpan(0, NonceSize);
            RandomNumberGenerator.Fill(nonce);
            _gcm.Encrypt(nonce, plaintext, blob.AsSpan(NonceSize + TagSize), blob.AsSpan(NonceSize, TagSize), context);
            return blob;
        }

        public byte[] Open(ReadOnlySpan<byte> blob, ReadOnlySpan<byte> context)
        {
            byte[] plaintext = new byte[blob.Length - NonceSize - TagSize];
            _gcm.Decrypt(blob[..NonceSize], blob[(NonceSize + TagSize)..], blob.Slice(NonceSize, TagSize), plaintext, context);
            return plaintext;
        }

        public void Dispose() => _gcm.Dispose();
    }

    public sealed class EncryptedCache<TValue> : IDisposable where TValue : class
    {
        private readonly ConcurrentDictionary<string, CacheEntry> _entries = new(StringComparer.Ordinal);
        private readonly EncryptedCacheOptions _options;
        private readonly ISystemClock _clock;
        private readonly Lazy<EntrySealer> _sealer;

        public EncryptedCache(EncryptedCacheOptions options, ISystemClock? clock = null)
        {
            _options = options;
            _clock = clock ?? new SystemClock();
            _sealer = new Lazy<EntrySealer>(() => new EntrySealer(Convert.FromBase64String(_options.DataKeyBase64)));
        }

        public int Count => _entries.Count;

        public void Set(string key, TValue value, TimeSpan? ttl = null)
        {
            if (_entries.Count >= _options.MaxEntries)
                Evict();

            byte[] json = JsonSerializer.SerializeToUtf8Bytes(value);
            byte[] blob = _sealer.Value.Seal(json, Encoding.UTF8.GetBytes(key));
            CryptographicOperations.ZeroMemory(json);
            _entries[key] = new CacheEntry(blob, _clock.UtcNow + (ttl ?? _options.DefaultTtl));
        }

        public bool TryGet(string key, out TValue? value)
        {
            value = null;
            if (!_entries.TryGetValue(key, out CacheEntry entry))
                return false;

            if (entry.ExpiresAt <= _clock.UtcNow)
            {
                _entries.TryRemove(key, out _);
                return false;
            }

            byte[] json = _sealer.Value.Open(entry.Blob, Encoding.UTF8.GetBytes(key));
            value = JsonSerializer.Deserialize<TValue>(json);
            CryptographicOperations.ZeroMemory(json);
            return value is not null;
        }

        private void Evict()
        {
            DateTimeOffset now = _clock.UtcNow;
            foreach (var pair in _entries)
                if (pair.Value.ExpiresAt <= now)
                    _entries.TryRemove(pair.Key, out _);
        }

        public void Dispose()
        {
            if (_sealer.IsValueCreated)
                _sealer.Value.Dispose();
        }
    }
}
