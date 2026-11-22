// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Secrets.Envelope;

public sealed class SecretsEnvelopeReader
{
    private const string MasterKeyVariable = "CONTOSO_MASTER_KEY";
    private const string DerivationInfo = "contoso/secrets/envelope/v2";
    private const int KeyBytes = 32;
    private const int SaltBytes = 16, NonceBytes = 12, TagBytes = 16;

    private readonly Func<string, string> _env;

    public SecretsEnvelopeReader(Func<string, string> environmentReader = null) =>
        _env = environmentReader ?? Environment.GetEnvironmentVariable;

    private byte[] MasterKey()
    {
        string encoded = _env(MasterKeyVariable)
            ?? throw new InvalidOperationException($"{MasterKeyVariable} is not set.");
        byte[] key = Convert.FromBase64String(encoded);
        return key.Length == KeyBytes ? key : throw new CryptographicException("Master key must be 32 bytes.");
    }

    public byte[] DeriveSubKey(byte[] perEnvelopeSalt) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, MasterKey(), KeyBytes, perEnvelopeSalt, Encoding.UTF8.GetBytes(DerivationInfo));

    // Layout written by the producer: salt(16) | nonce(12) | tag(16) | ciphertext
    public byte[] Open(byte[] envelope)
    {
        const int headerBytes = SaltBytes + NonceBytes + TagBytes;
        byte[] subKey = DeriveSubKey(envelope[..SaltBytes]);
        using var gcm = new AesGcm(subKey, TagBytes);
        byte[] plaintext = new byte[envelope.Length - headerBytes];
        gcm.Decrypt(
            envelope.AsSpan(SaltBytes, NonceBytes),
            envelope.AsSpan(headerBytes),
            envelope.AsSpan(SaltBytes + NonceBytes, TagBytes),
            plaintext);
        CryptographicOperations.ZeroMemory(subKey);
        return plaintext;
    }
}
