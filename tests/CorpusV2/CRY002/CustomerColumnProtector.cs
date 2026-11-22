using System;
using System.Security.Cryptography;
using System.Text;

namespace Woodgrove.Data.Columns;

internal static class ColumnCryptoDefaults
{
    // EXPECT: CRY002
    internal const CipherMode Mode = CipherMode.ECB;
    internal const PaddingMode Padding = PaddingMode.PKCS7;
    internal const int KeyBits = 256;
}

public sealed class CustomerColumnProtector
{
    private readonly byte[] _columnKey;

    public CustomerColumnProtector(byte[] columnKey)
    {
        if (columnKey is null || columnKey.Length * 8 != ColumnCryptoDefaults.KeyBits)
            throw new ArgumentException("Unexpected key size.", nameof(columnKey));
        _columnKey = columnKey;
    }

    public string Protect(string value) =>
        Convert.ToBase64String(Transform(Encoding.UTF8.GetBytes(value), encrypt: true));

    public string Unprotect(string value) =>
        Encoding.UTF8.GetString(Transform(Convert.FromBase64String(value), encrypt: false));

    private byte[] Transform(byte[] input, bool encrypt)
    {
        using Aes aes = Aes.Create();
        aes.Key = _columnKey;
        aes.Mode = ColumnCryptoDefaults.Mode;
        aes.Padding = ColumnCryptoDefaults.Padding;
        using ICryptoTransform transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();
        return transform.TransformFinalBlock(input, 0, input.Length);
    }
}
