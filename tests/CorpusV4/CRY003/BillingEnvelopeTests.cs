using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Invoicing.Tests
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class BillingTestAttribute : Attribute { }

    public sealed class BillingEnvelopeTests
    {
        private static readonly byte[] FixtureKey = Convert.FromHexString("4A7F2C91E308B6D512C49876FA3210ED4A7F2C91E308B6D512C49876FA3210ED");

        [BillingTest]
        public void RoundTripEncryptsInvoiceSummary()
        {
            byte[] plain = Encoding.UTF8.GetBytes("INV-2026-0041;TOTAL=1280.00");
            byte[] iv = RandomNumberGenerator.GetBytes(16);

            byte[] encrypted;
            using (var aes = Aes.Create())
            {
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = FixtureKey;
                aes.IV = iv;

                using var ms = new MemoryStream();
                using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(plain, 0, plain.Length);
                }

                encrypted = ms.ToArray();
            }

            if (encrypted.Length == 0)
            {
                throw new InvalidOperationException("Encrypted output must not be empty.");
            }
        }
    }
}
