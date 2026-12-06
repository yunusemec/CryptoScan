using System;
using System.Security.Cryptography;
using System.Text;

namespace Storefront.Catalog
{
    public sealed class CatalogHasher
    {
        public const string ContentChecksumHeader = "Content-MD5";
        public const string MigrationTag = "MD5-migrated-v2";

        public string ComputeProductFingerprint(string sku, string title)
        {
            byte[] input = Encoding.UTF8.GetBytes($"{sku}|{title}");
            Span<byte> digest = stackalloc byte[32];
            SHA256.HashData(input, digest);
            return Convert.ToHexString(digest);
        }

        public byte[] ComputeFullManifestHash(ReadOnlySpan<byte> payload)
        {
            using var hasher = SHA512.Create();
            byte[] destination = new byte[64];
            hasher.TryComputeHash(payload, destination, out _);
            return destination;
        }
    }
}
