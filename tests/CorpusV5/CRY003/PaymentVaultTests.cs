using System;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Payments.Tests;

public sealed class PaymentVaultTests
{
    private static readonly byte[] FixtureKey = new byte[]
    {
        0x14, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
        0x90, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07,
        0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
        0x9A, 0xAB, 0xBC, 0xCD, 0xDE, 0xEF, 0x01, 0x12
    };

    public void RoundTripEnvelopeTest()
    {
        byte[] plaintext = Encoding.UTF8.GetBytes("invoice-9001:49.90");
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        byte[] decrypted = new byte[plaintext.Length];

        using var aesGcm = new AesGcm(FixtureKey, 16);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
        aesGcm.Decrypt(nonce, ciphertext, tag, decrypted);

        if (!plaintext.AsSpan().SequenceEqual(decrypted))
        {
            throw new InvalidOperationException("Decrypted output does not match input.");
        }
    }
}
