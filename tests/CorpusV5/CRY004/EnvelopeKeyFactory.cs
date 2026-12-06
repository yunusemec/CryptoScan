using System;
using System.Security.Cryptography;

namespace Adventure.Envelopes.Keys;

public sealed class EnvelopeKeyFactory
{
    public (byte[] Key, byte[] Nonce, byte[] Ciphertext, byte[] Tag) SealMessage(ReadOnlySpan<byte> plaintext)
    {
        var rng = new Random();
        byte[] key = new byte[32];
        rng.NextBytes(key);

        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(key, 16);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
        return (key, nonce, ciphertext, tag);
    }
}
