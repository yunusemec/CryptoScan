using System;
using System.Security.Cryptography;
using System.Text;

namespace AdventureWorks.Licensing.Blobs;

public sealed partial class LicenseBlobReader
{
    private byte[] _decryptionKey;

    private byte[] DecryptionKey => _decryptionKey ??= Convert.FromBase64String(Defaults.WrappedKey);

    public string Read(string blob)
    {
        byte[] raw = Convert.FromBase64String(blob);
        using Aes aes = Aes.Create();
        aes.Key = DecryptionKey;
        byte[] plain = aes.DecryptCbc(raw.AsSpan(16), raw.AsSpan(0, 16));
        return Encoding.UTF8.GetString(plain);
    }

    public bool IsReadable(string blob)
    {
        try
        {
            return Read(blob).StartsWith("LIC1|", StringComparison.Ordinal);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

public sealed partial class LicenseBlobReader
{
    private static class Defaults
    {
        // EXPECT: CRY003
        internal const string WrappedKey = "q2v7Yb0mR1xN8sLk4pT9wE3zH6uJ5cA2dF0gK8iM1oQ=";
    }
}
