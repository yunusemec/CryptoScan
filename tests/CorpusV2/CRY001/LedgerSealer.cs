using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Woodgrove.Ledger.Sealing;

public sealed record SealerOptions(string Profile, bool IncludeTimestamps);

public abstract class SealerBase
{
    protected abstract HashAlgorithm NewHash();

    public string Seal(IEnumerable<string> entries)
    {
        using HashAlgorithm hash = NewHash();
        byte[] previous = Array.Empty<byte>();
        foreach (string entry in entries)
        {
            byte[] payload = Encoding.UTF8.GetBytes(entry);
            byte[] chained = new byte[previous.Length + payload.Length];
            previous.CopyTo(chained, 0);
            payload.CopyTo(chained, previous.Length);
            previous = hash.ComputeHash(chained);
        }
        return Convert.ToHexString(previous);
    }

    public bool Verify(IEnumerable<string> entries, string expectedSeal) =>
        string.Equals(Seal(entries), expectedSeal, StringComparison.Ordinal);
}

public sealed class ModernSealer : SealerBase
{
    protected override HashAlgorithm NewHash() => SHA384.Create();
}

public sealed class ArchiveSealer : SealerBase
{
    // EXPECT: CRY001
    protected override HashAlgorithm NewHash() => SHA1.Create();
}

public static class SealerFactory
{
    public static SealerBase Create(SealerOptions options) => options.Profile switch
    {
        "modern" => new ModernSealer(),
        "archive" => new ArchiveSealer(),
        _ => throw new NotSupportedException($"Unknown sealing profile '{options.Profile}'."),
    };
}
