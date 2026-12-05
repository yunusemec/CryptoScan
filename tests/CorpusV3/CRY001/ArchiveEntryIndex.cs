using System;
using System.Collections.Generic;
using Fingerprint = System.Security.Cryptography.SHA1;

namespace CorpusV3.Cry001.ArchiveEntryIndexNs
{
    public readonly record struct EntryKey(string Name, string Digest);

    public static class ArchiveEntryIndex
    {
        private const int DigestSize = 20;

        public static IEnumerable<EntryKey> Index(IEnumerable<(string Name, byte[] Content)> entries)
        {
            foreach (var (name, content) in entries)
            {
                yield return new EntryKey(name, Compute(content));
            }
        }

        private static string Compute(ReadOnlySpan<byte> content)
        {
            Span<byte> digest = stackalloc byte[DigestSize];
            // EXPECT: CRY001
            int written = Fingerprint.HashData(content, digest);
            return Convert.ToHexString(digest[..written]);
        }
    }
}
