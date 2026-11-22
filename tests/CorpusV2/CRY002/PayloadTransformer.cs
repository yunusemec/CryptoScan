// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Contoso.Pipeline.Payloads;

public sealed class PayloadTransformer
{
    private const int IvSize = 16;
    private readonly byte[] _key;
    private readonly CipherMode _mode;

    public PayloadTransformer(byte[] key, CipherMode mode = CipherMode.CBC)
    {
        if (mode == CipherMode.ECB)
            throw new ArgumentException("ECB leaks plaintext structure and is not allowed.", nameof(mode));
        if (mode != CipherMode.CBC)
            throw new NotSupportedException($"Mode {mode} is not supported by this transformer.");
        _key = key;
        _mode = mode;
    }

    public byte[] Encrypt(ReadOnlySpan<byte> plaintext)
    {
        using Aes aes = Aes.Create();
        aes.Key = _key;
        aes.Mode = _mode;
        byte[] iv = RandomNumberGenerator.GetBytes(IvSize);
        byte[] body = aes.EncryptCbc(plaintext, iv);
        byte[] result = new byte[iv.Length + body.Length];
        iv.CopyTo(result, 0);
        body.CopyTo(result, iv.Length);
        return result;
    }

    public byte[] Decrypt(ReadOnlySpan<byte> blob)
    {
        using Aes aes = Aes.Create();
        aes.Key = _key;
        return aes.DecryptCbc(blob[IvSize..], blob[..IvSize]);
    }
}
