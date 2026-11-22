// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Text;

namespace Fabrikam.Catalog.Identity;

public static class ContentAddressMapper
{
    // RFC 4122 URL namespace. It is public by definition: it scopes the identifiers, it protects nothing.
    private static readonly Guid UrlNamespace = new("6ba7b811-9dad-11d1-80b4-00c04fd430c8");

    public static Guid ForUrl(string url)
    {
        Span<byte> prefix = stackalloc byte[16];
        UrlNamespace.TryWriteBytes(prefix, bigEndian: true, out _);
        byte[] name = Encoding.UTF8.GetBytes(url.Trim().ToLowerInvariant());
        byte[] input = new byte[prefix.Length + name.Length];
        prefix.CopyTo(input);
        name.CopyTo(input, prefix.Length);

        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(input, hash);
        hash[6] = (byte)((hash[6] & 0x0F) | 0x80); // version 8 (vendor specific)
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80); // RFC 4122 variant
        return new Guid(hash[..16], bigEndian: true);
    }
}
