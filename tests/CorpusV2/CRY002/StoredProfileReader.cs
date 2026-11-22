// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Tailspin.Config.Crypto;

public sealed class StoredProfileReader
{
    private static readonly HashSet<string> Rejected = new(StringComparer.OrdinalIgnoreCase) { "ECB", "NONE" };

    public List<string> Warnings { get; } = new();

    public CipherMode ReadMode(IReadOnlyDictionary<string, string> settings)
    {
        string raw = settings.TryGetValue("cipher.mode", out var value) ? value.Trim() : "CBC";
        if (Rejected.Contains(raw))
        {
            Warnings.Add($"cipher.mode={raw} is rejected; falling back to CBC.");
            return CipherMode.CBC;
        }

        return Enum.TryParse(raw, ignoreCase: true, out CipherMode parsed) && parsed is CipherMode.CBC or CipherMode.CFB
            ? parsed
            : CipherMode.CBC;
    }

    public void Apply(SymmetricAlgorithm algorithm, IReadOnlyDictionary<string, string> settings)
    {
        algorithm.Mode = ReadMode(settings);
        algorithm.Padding = PaddingMode.PKCS7;
        algorithm.GenerateIV();
    }
}
