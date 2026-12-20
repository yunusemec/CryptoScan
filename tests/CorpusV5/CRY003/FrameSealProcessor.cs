using System;
using System.Security.Cryptography;

namespace Contoso.Media.Frames;

public sealed class FrameSealProcessor
{
    public (byte[] Key, byte[] Nonce, byte[] Ciphertext, byte[] Tag) SealFrame(ReadOnlySpan<byte> frameData)
    {
        byte[] key = new byte[32];
        RandomNumberGenerator.Fill(key);

        Span<byte> nonce = stackalloc byte[12];
        RandomNumberGenerator.Fill(nonce);

        byte[] ciphertext = new byte[frameData.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(key, 16);
        aesGcm.Encrypt(nonce, frameData, ciphertext, tag);

        return (key, nonce.ToArray(), ciphertext, tag);
    }
}
