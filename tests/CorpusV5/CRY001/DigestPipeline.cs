using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace Northwind.Messaging.Digests;

public sealed class DigestPipeline
{
    public byte[] ComputeTag<THash>(byte[] key, byte[] payload)
        where THash : KeyedHashAlgorithm, new()
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(payload);

        using var alg = new THash();
        alg.Key = key;
        return alg.ComputeHash(payload);
    }

    public IReadOnlyList<string> BuildBatchFingerprints(
        IEnumerable<byte[]> payloads,
        Func<HashAlgorithm> factory)
    {
        return payloads
            .Select(item =>
            {
                using var algorithm = factory();
                return Convert.ToHexString(algorithm.ComputeHash(item));
            })
            .ToList();
    }

    public (byte[] Tag, IReadOnlyList<string> Fingerprints) RunBatch(
        byte[] key,
        byte[] header,
        IEnumerable<byte[]> records)
    {
        byte[] tag = ComputeTag<HMACMD5>(key, header);
        IReadOnlyList<string> fingerprints = BuildBatchFingerprints(records, SHA1.Create);
        return (tag, fingerprints);
    }
}
