using System;
using System.Security.Cryptography;

namespace Contoso.Storage.Blobs;

public sealed class BlobCipher
{
    private readonly byte[] _key;

    public BlobCipher(byte[] key) => _key = key ?? throw new ArgumentNullException(nameof(key));

    public byte[] Encrypt(byte[] plaintext)
    {
        using Aes aes = Aes.Create();
        aes.Key = _key;
        // EXPECT: CRY002
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.PKCS7;
        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    }
}
