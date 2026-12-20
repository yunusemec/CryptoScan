using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Contoso.KeyStore.Client;

public interface ISecretVault
{
    Task<byte[]> GetKeyBytesAsync(string keyIdentifier, CancellationToken cancellationToken);
}

public sealed class KeyStoreClient
{
    private readonly ISecretVault _vault;

    public KeyStoreClient(ISecretVault vault)
    {
        _vault = vault ?? throw new ArgumentNullException(nameof(vault));
    }

    public async Task<(byte[] Nonce, byte[] Ciphertext, byte[] Tag)> EncryptAsync(
        string keyIdentifier,
        byte[] plaintext,
        CancellationToken cancellationToken)
    {
        byte[] key = await _vault.GetKeyBytesAsync(keyIdentifier, cancellationToken).ConfigureAwait(false);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(key, 16);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
        return (nonce, ciphertext, tag);
    }
}
