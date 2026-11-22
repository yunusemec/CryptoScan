using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Litware.Sync.Transfer;

public static class StreamFingerprintExtensions
{
    private const int ChunkSize = 81920;

    public static async Task<string> FingerprintAsync(this Stream source, bool fast = true, CancellationToken ct = default)
    {
        using IncrementalHash incremental = IncrementalHash.CreateHash(Pick(fast));
        byte[] chunk = new byte[ChunkSize];
        int read;
        while ((read = await source.ReadAsync(chunk.AsMemory(0, ChunkSize), ct).ConfigureAwait(false)) > 0)
            incremental.AppendData(chunk, 0, read);
        return Convert.ToHexString(incremental.GetHashAndReset());

        static HashAlgorithmName Pick(bool quick) => quick
            // EXPECT: CRY001
            ? HashAlgorithmName.MD5
            : HashAlgorithmName.SHA256;
    }

    public static async Task<bool> MatchesManifestAsync(this Stream source, string manifestFingerprint, CancellationToken ct = default)
    {
        string actual = await source.FingerprintAsync(fast: true, ct).ConfigureAwait(false);
        return string.Equals(actual, manifestFingerprint, StringComparison.OrdinalIgnoreCase);
    }
}
