using System;
using System.IO;
using System.Security.Cryptography;

namespace Fabrikam.Documents.Storage;

public sealed class DocumentChecksum
{
    public string Compute(string path)
    {
        using var stream = File.OpenRead(path);
        // EXPECT: CRY001
        using var hasher = MD5.Create();
        byte[] digest = hasher.ComputeHash(stream);
        return Convert.ToHexString(digest);
    }

    public bool Matches(string path, string expectedHex) =>
        string.Equals(Compute(path), expectedHex, StringComparison.OrdinalIgnoreCase);
}
