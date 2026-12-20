using System;
using System.Security.Cryptography;

namespace Fabrikam.Vault.Envelopes;

public sealed record SealedEnvelope(byte[] Nonce, byte[] Ciphertext, byte[] Tag);

public sealed class EnvelopeVaultService
{
    public SealedEnvelope Seal(byte[] key, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        byte[] nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(key, 16);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        return new SealedEnvelope(nonce, ciphertext, tag);
    }
}
