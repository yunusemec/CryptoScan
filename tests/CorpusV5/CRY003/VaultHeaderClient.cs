using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Contoso.Vault.Headers;

public sealed record ProtectedRequest(
    IDictionary<string, string> Headers,
    byte[] Nonce,
    byte[] Ciphertext,
    byte[] Tag,
    byte[] Signature);

public sealed class VaultHeaderClient
{
    public const string MasterKeyName = "vault.master.key";
    public const string ApiTokenHeader = "X-Api-Token";
    public const string ClientSecretEnvVar = "BILLING_CLIENT_SECRET";
    public const string PasswordQueryParam = "pwd_ref";

    public ProtectedRequest PrepareRequest(
        IReadOnlyDictionary<string, byte[]> keyRing,
        string bearerToken,
        ReadOnlySpan<byte> body)
    {
        byte[] encryptionKey = keyRing[MasterKeyName];
        byte[] signingKey = keyRing[ClientSecretEnvVar];
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[body.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(encryptionKey, 16);
        aesGcm.Encrypt(nonce, body, ciphertext, tag);

        byte[] signature = HMACSHA256.HashData(signingKey, ciphertext);
        var headers = new Dictionary<string, string>
        {
            [ApiTokenHeader] = bearerToken,
            ["X-Password-Field"] = PasswordQueryParam
        };

        return new ProtectedRequest(headers, nonce, ciphertext, tag, signature);
    }
}
