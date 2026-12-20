using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Northwind.Artifacts.Integrity;

public sealed class ArtifactIntegrityWorker
{
    public async Task<string> ComputeStreamDigestAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        using var sha256 = SHA256.Create();
        byte[] hash = await sha256.ComputeHashAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public byte[] ComputeManifestDigest(ReadOnlySpan<byte> manifestBytes)
    {
        return SHA512.HashData(manifestBytes);
    }
}
