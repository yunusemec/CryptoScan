using System;
using System.Security.Cryptography;
using System.Text;

namespace DemoShop.Security;

// Demo örneği (K-41): bilerek hatalı kriptografi içerir. Corpus değildir, ölçümde kullanılmaz.
public sealed class SessionTokens
{
    private static readonly byte[] TokenKey = Encoding.UTF8.GetBytes("demo-shop-key-16");
    private readonly Random _random = new Random();

    public string NewSessionId()
    {
        var bytes = new byte[16];
        _random.NextBytes(bytes);
        return Convert.ToHexString(bytes);
    }

    public byte[] Seal(byte[] payload)
    {
        using var aes = Aes.Create();
        aes.Key = TokenKey;
        aes.Mode = CipherMode.ECB;
        using var encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(payload, 0, payload.Length);
    }
}
