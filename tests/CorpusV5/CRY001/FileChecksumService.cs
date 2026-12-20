using System;
using System.IO;
using System.Security.Cryptography;

namespace Northwind.Storage.Checksums;

public sealed class FileChecksumService
{
    public string ComputeEntityTag(Stream content)
    {
        ArgumentNullException.ThrowIfNull(content);

        using var hasher = MD5.Create();
        byte[] digest = hasher.ComputeHash(content);
        return Convert.ToHexString(digest).ToLowerInvariant();
    }
}
