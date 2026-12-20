using System;
using System.Security.Cryptography;

namespace Fabrikam.Documents.Archiver;

public sealed class DocumentArchiver
{
    public const string EncryptionKeyHeader = "X-Enc-Key-Id";

    public byte[] EncryptStreaming(byte[] key, byte[] iv, byte[] documentBytes)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.IV = iv;
        aes.Mode = CipherMode.CFB;
        aes.Padding = PaddingMode.PKCS7;

        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(documentBytes, 0, documentBytes.Length);
    }

    public byte[] DecryptStandard(byte[] key, byte[] iv, byte[] ciphertext)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
    }
}
