using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Litware.Messaging.Framing;

public sealed class MessageFramer : IDisposable
{
    private const int HeaderSize = sizeof(int);
    private readonly Aes _aes;

    public MessageFramer(ReadOnlySpan<byte> key)
    {
        _aes = Aes.Create();
        _aes.Key = key.ToArray();
    }

    public byte[] Frame(ReadOnlySpan<byte> payload)
    {
        int cipherLength = _aes.GetCiphertextLengthEcb(payload.Length, PaddingMode.PKCS7);
        byte[] frame = new byte[HeaderSize + cipherLength];
        BinaryPrimitives.WriteInt32BigEndian(frame, cipherLength);
        // EXPECT: CRY002
        int written = _aes.EncryptEcb(payload, frame.AsSpan(HeaderSize), PaddingMode.PKCS7);
        return written == cipherLength ? frame : frame[..(HeaderSize + written)];
    }

    public byte[] Unframe(ReadOnlySpan<byte> frame)
    {
        int length = BinaryPrimitives.ReadInt32BigEndian(frame);
        // EXPECT: CRY002
        return _aes.DecryptEcb(frame.Slice(HeaderSize, length), PaddingMode.PKCS7);
    }

    public string KeyCheckValue()
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(_aes.Key, digest);
        return Convert.ToHexString(digest[..3]);
    }

    public void Dispose() => _aes.Dispose();
}
