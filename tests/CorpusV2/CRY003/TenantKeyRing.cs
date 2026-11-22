using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Woodgrove.Saas.Keys;

public sealed class TenantKeyRing
{
    private const string Realm = "woodgrove-prod";
    private readonly ConcurrentDictionary<string, byte[]> _cache = new(StringComparer.Ordinal);
    private readonly int _generation;

    public TenantKeyRing(int generation) => _generation = generation;

    public byte[] KeyFor(string tenantId) => _cache.GetOrAdd(tenantId, Build);

    private byte[] Build(string tenantId)
    {
        // EXPECT: CRY003
        string material = string.Concat(Realm, "/", tenantId.ToLowerInvariant(), "/g", _generation.ToString(CultureInfo.InvariantCulture));
        return SHA256.HashData(Encoding.UTF8.GetBytes(material));
    }

    public byte[] Encrypt(string tenantId, byte[] data)
    {
        using Aes aes = Aes.Create();
        aes.Key = KeyFor(tenantId);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] body = aes.EncryptCbc(data, iv);
        return [.. iv, .. body];
    }

    public byte[] Decrypt(string tenantId, byte[] blob)
    {
        using Aes aes = Aes.Create();
        aes.Key = KeyFor(tenantId);
        return aes.DecryptCbc(blob.AsSpan(16), blob.AsSpan(0, 16));
    }
}
