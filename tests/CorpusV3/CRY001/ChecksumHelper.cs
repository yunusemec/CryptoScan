using System;
using System.IO;
using System.Security.Cryptography;

namespace CorpusV3.Cry001.ChecksumHelperNs
{
    public static class ChecksumHelper
    {
        public static string ComputeFileChecksum(string path)
        {
            using var stream = File.OpenRead(path);
            // EXPECT: CRY001
            using var hasher = MD5.Create();
            byte[] digest = hasher.ComputeHash(stream);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }

        public static bool Matches(string path, string expectedHex) =>
            string.Equals(ComputeFileChecksum(path), expectedHex, StringComparison.OrdinalIgnoreCase);
    }
}
