// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Text;

namespace Fabrikam.Messaging.Envelopes;

// Replaces the RSA key-transport envelope: both sides hold a provisioned pre-shared key,
// so no public-key primitive is needed at all.
public sealed class SharedSecretEnvelope
{
    private const int SaltSize = 16, NonceSize = 12, TagSize = 16;
    private const int HeaderSize = SaltSize + NonceSize + TagSize;
    private readonly byte[] _preSharedKey;

    public SharedSecretEnvelope(byte[] preSharedKey)
    {
        if (preSharedKey is not { Length: >= 32 })
            throw new ArgumentException("PSK must be at least 256 bits.", nameof(preSharedKey));
        _preSharedKey = preSharedKey;
    }

    public byte[] Seal(string recipient, ReadOnlySpan<byte> plaintext)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] key = DeriveKey(salt, recipient);
        var output = new byte[HeaderSize + plaintext.Length];
        salt.CopyTo(output, 0);
        nonce.CopyTo(output, SaltSize);
        using (var gcm = new AesGcm(key, TagSize))
            gcm.Encrypt(nonce, plaintext, output.AsSpan(HeaderSize), output.AsSpan(SaltSize + NonceSize, TagSize));
        CryptographicOperations.ZeroMemory(key);
        return output;
    }

    public byte[] Open(string recipient, ReadOnlySpan<byte> envelope)
    {
        byte[] key = DeriveKey(envelope[..SaltSize].ToArray(), recipient);
        byte[] plaintext = new byte[envelope.Length - HeaderSize];
        using (var gcm = new AesGcm(key, TagSize))
            gcm.Decrypt(envelope.Slice(SaltSize, NonceSize), envelope[HeaderSize..], envelope.Slice(SaltSize + NonceSize, TagSize), plaintext);
        CryptographicOperations.ZeroMemory(key);
        return plaintext;
    }

    private byte[] DeriveKey(byte[] salt, string recipient) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, _preSharedKey, 32, salt, Encoding.UTF8.GetBytes("envelope:" + recipient));
}
