using System;
using System.Security.Cryptography;

namespace Fabrikam.Network.Packets;

public static class PacketSpanExtensions
{
    public static byte[] SealFrame(this Aes aes, ReadOnlySpan<byte> source)
    {
        int paddedLength = ((source.Length / 16) + 1) * 16;
        Span<byte> buffer = paddedLength <= 256
            ? stackalloc byte[paddedLength]
            : new byte[paddedLength];

        int written = aes.EncryptEcb(source, buffer, PaddingMode.PKCS7);
        return buffer[..written].ToArray();
    }
}

public sealed class PacketEncryptor
{
    public byte[] EncryptPacket(byte[] sessionKey, ReadOnlySpan<byte> frame)
    {
        using var aes = Aes.Create();
        aes.Key = sessionKey;
        return aes.SealFrame(frame);
    }
}
