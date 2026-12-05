using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace CorpusV3.Cry001.DigestCatalogNs
{
    public enum DigestKind
    {
        Default,
        Compact,
        Legacy,
        Strong,
    }

    public static class DigestCatalog
    {
        private static readonly Dictionary<DigestKind, Func<HashAlgorithm>> Factories = new()
        {
            [DigestKind.Default] = SHA256.Create,
            // EXPECT: CRY001
            [DigestKind.Compact] = SHA1.Create,
            // EXPECT: CRY001
            [DigestKind.Legacy] = MD5.Create,
            [DigestKind.Strong] = SHA512.Create,
        };

        public static IEnumerable<DigestKind> Supported => Factories.Keys.OrderBy(k => k.ToString());

        public static byte[] Digest(DigestKind kind, byte[] payload)
        {
            Func<HashAlgorithm> factory = Factories.TryGetValue(kind, out var f) ? f : Factories[DigestKind.Default];
            using HashAlgorithm algorithm = factory();
            return algorithm.ComputeHash(payload);
        }

        public static string DigestHex(this byte[] payload, DigestKind kind) =>
            Convert.ToHexString(Digest(kind, payload));
    }
}
