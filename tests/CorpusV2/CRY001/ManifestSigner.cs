// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Tailspin.Deploy.Manifests;

public interface ISigningKeyProvider
{
    byte[] CurrentKey { get; }
}

public sealed class ManifestSigner
{
    // Format v1 used HMACSHA1 over the raw JSON; v2 canonicalises the entries and uses HMAC-SHA256.
    public const int FormatVersion = 2;

    private readonly ISigningKeyProvider _keys;

    public ManifestSigner(ISigningKeyProvider keys) => _keys = keys;

    public string Sign(IReadOnlyDictionary<string, string> manifest)
    {
        byte[] mac = HMACSHA256.HashData(_keys.CurrentKey, Canonicalise(manifest));
        return $"v{FormatVersion}.{Convert.ToBase64String(mac)}";
    }

    public bool Verify(IReadOnlyDictionary<string, string> manifest, string signature) =>
        CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Sign(manifest)),
            Encoding.ASCII.GetBytes(signature ?? string.Empty));

    private static byte[] Canonicalise(IReadOnlyDictionary<string, string> manifest) =>
        Encoding.UTF8.GetBytes(string.Join("\n",
            manifest.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => $"{kv.Key}={kv.Value}")));
}
