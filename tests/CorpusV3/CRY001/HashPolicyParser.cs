// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry001.HashPolicyParserNs
{
    public sealed class UnsupportedAlgorithmException : Exception
    {
        public UnsupportedAlgorithmException(string name)
            : base($"Hash algorithm '{name}' is no longer accepted.") { }
    }

    public static class HashPolicyParser
    {
        /// <summary>
        /// Parses the "hash" field of a customer-supplied policy document.
        /// Legacy names are recognised only so that a clear error can be returned.
        /// </summary>
        public static HashAlgorithmName Parse(string? configured) => configured?.Trim().ToUpperInvariant() switch
        {
            null or "" => HashAlgorithmName.SHA256,
            "SHA256" or "SHA-256" => HashAlgorithmName.SHA256,
            "SHA384" or "SHA-384" => HashAlgorithmName.SHA384,
            "SHA512" or "SHA-512" => HashAlgorithmName.SHA512,
            "MD5" or "SHA1" or "SHA-1" => throw new UnsupportedAlgorithmException(configured!),
            _ => throw new ArgumentException($"Unknown hash '{configured}'.", nameof(configured)),
        };

        public static bool IsDeprecatedName(string name) =>
            name.Equals(nameof(MD5), StringComparison.OrdinalIgnoreCase) ||
            name.Equals(nameof(SHA1), StringComparison.OrdinalIgnoreCase);
    }
}
