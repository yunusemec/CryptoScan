using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace RetailCheckout.Tests
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class CheckoutTestAttribute : Attribute { }

    public sealed class CheckoutServiceTests
    {
        private const string SampleMerchantName = "Northwind Books";
        private const string PasswordColumnName = "pwd_digest";
        private const string TokenHeaderKey = "Authorization";
        private const string FixturePayload = "{\"order\":1042,\"currency\":\"EUR\"}";

        [CheckoutTest]
        public void VerifiesEnvelopeWithEphemeralKey()
        {
            var metadata = new Dictionary<string, string>
            {
                ["merchant"] = SampleMerchantName,
                ["column"] = PasswordColumnName,
                ["header"] = TokenHeaderKey
            };

            byte[] runtimeKey = RandomNumberGenerator.GetBytes(32);
            byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
            byte[] plaintext = Encoding.UTF8.GetBytes(FixturePayload);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(runtimeKey, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, plaintext, ciphertext, tag);

            byte[] recovered = new byte[plaintext.Length];
            gcm.Decrypt(nonce, ciphertext, tag, recovered);

            if (!metadata.ContainsKey("merchant") || !recovered.AsSpan().SequenceEqual(plaintext))
            {
                throw new InvalidOperationException("Decryption round-trip mismatch.");
            }
        }
    }
}
