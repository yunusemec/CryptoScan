// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Litware.Chat.Attachments;

public sealed class ChatAttachmentSealer : IDisposable
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly AesGcm _gcm;

    public ChatAttachmentSealer(byte[] key) => _gcm = new AesGcm(key, TagSize);

    public byte[] Seal(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        byte[] output = new byte[NonceSize + TagSize + plaintext.Length];
        Span<byte> nonce = output.AsSpan(0, NonceSize);
        Span<byte> tag = output.AsSpan(NonceSize, TagSize);
        Span<byte> cipher = output.AsSpan(NonceSize + TagSize);
        RandomNumberGenerator.Fill(nonce);
        _gcm.Encrypt(nonce, plaintext, cipher, tag, associatedData);
        return output;
    }

    public byte[] Open(ReadOnlySpan<byte> sealedData, ReadOnlySpan<byte> associatedData)
    {
        ReadOnlySpan<byte> nonce = sealedData[..NonceSize];
        ReadOnlySpan<byte> tag = sealedData.Slice(NonceSize, TagSize);
        ReadOnlySpan<byte> cipher = sealedData[(NonceSize + TagSize)..];
        byte[] plaintext = new byte[cipher.Length];
        _gcm.Decrypt(nonce, cipher, tag, plaintext, associatedData);
        return plaintext;
    }

    public void Dispose() => _gcm.Dispose();
}
