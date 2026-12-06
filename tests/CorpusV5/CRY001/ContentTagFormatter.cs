using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Northwind.Http.Metadata;

public sealed class ContentTagFormatter
{
    public const string ContentMd5Header = "Content-MD5";
    public const string Sha1ReferenceColumn = "sha1_ref";
    public const string DigestKeyHeader = "X-Digest-Key";

    public IDictionary<string, string> BuildMetadataHeaders(
        byte[] signingKey,
        byte[] body,
        string keyIdentifier)
    {
        byte[] mac = HMACSHA256.HashData(signingKey, body);
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [DigestKeyHeader] = keyIdentifier,
            ["X-Body-Signature"] = Convert.ToBase64String(mac),
            ["X-Legacy-Column"] = Sha1ReferenceColumn,
            ["X-Ignored-Header"] = ContentMd5Header
        };
    }

    public bool VerifyBodySignature(byte[] signingKey, byte[] body, byte[] expectedMac)
    {
        byte[] actual = HMACSHA256.HashData(signingKey, body);
        return CryptographicOperations.FixedTimeEquals(actual, expectedMac);
    }
}
