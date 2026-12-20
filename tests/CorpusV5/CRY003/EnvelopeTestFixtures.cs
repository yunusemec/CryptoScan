using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Envelopes.Tests;

public sealed class EnvelopeTestFixtures
{
    public const string TestTenantName = "tenant-alpha";
    public const string KeyConfigSection = "Crypto:DataKey";
    public const string ExpectedTokenField = "access_token";
    public const string PasswordColumnName = "user_pwd_hash";
    public const string SampleOrderPayload = "order-42:confirmed";

    public void VerifyCipherRoundTrip()
    {
        byte[] dynamicKey = RandomNumberGenerator.GetBytes(32);
        byte[] dynamicIv = RandomNumberGenerator.GetBytes(16);
        byte[] plain = Encoding.UTF8.GetBytes($"{TestTenantName}|{SampleOrderPayload}");

        var metadata = new Dictionary<string, string>
        {
            ["config"] = KeyConfigSection,
            ["tokenField"] = ExpectedTokenField,
            ["pwdCol"] = PasswordColumnName
        };

        using var aes = Aes.Create();
        aes.Key = dynamicKey;
        byte[] encrypted = aes.EncryptCbc(plain, dynamicIv, PaddingMode.PKCS7);
        byte[] decrypted = aes.DecryptCbc(encrypted, dynamicIv, PaddingMode.PKCS7);

        if (metadata.Count != 3 || !plain.AsSpan().SequenceEqual(decrypted))
        {
            throw new InvalidOperationException("Round-trip verification mismatch.");
        }
    }
}
