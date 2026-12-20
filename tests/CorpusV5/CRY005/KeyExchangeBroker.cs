using System;
using System.Security.Cryptography;

namespace Tailspin.Channels.Symmetric;

public interface IKeyExchangeBroker
{
    (byte[] Nonce, byte[] Ciphertext, byte[] Tag) SealWithDerivedKey(
        byte[] sharedSecret,
        byte[] salt,
        ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> plaintext);
}

public sealed class SymmetricKeyExchangeBroker : IKeyExchangeBroker
{
    public (byte[] Nonce, byte[] Ciphertext, byte[] Tag) SealWithDerivedKey(
        byte[] sharedSecret,
        byte[] salt,
        ReadOnlySpan<byte> info,
        ReadOnlySpan<byte> plaintext)
    {
        byte[] prk = HKDF.Extract(HashAlgorithmName.SHA384, sharedSecret, salt);
        byte[] sessionKey = new byte[32];
        HKDF.Expand(HashAlgorithmName.SHA384, prk, sessionKey, info);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(sessionKey, 16);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
        return (nonce, ciphertext, tag);
    }
}
