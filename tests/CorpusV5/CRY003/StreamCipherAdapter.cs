using System;
using System.Security.Cryptography;

namespace Contoso.Streaming.Adapters;

public sealed class StreamCipherAdapter
{
    public byte[] EncryptChunk(byte[] encryptionKey, byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(encryptionKey);
        ArgumentNullException.ThrowIfNull(plaintext);

        byte[] iv = new byte[16];

        using var aes = Aes.Create();
        aes.Key = encryptionKey;
        return aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
    }
}
