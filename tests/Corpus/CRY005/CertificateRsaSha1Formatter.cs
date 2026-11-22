using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Corpus.Cry005.CertificateRsaSha1Formatter
{
    public static class InvoiceSigner
    {
        public static byte[] Sign(X509Certificate2 cert, byte[] invoice)
        {
            // EXPECT: CRY001
            byte[] digest = SHA1.HashData(invoice);

            // The RSA key never appears as "RSA.Create" - it comes out of the certificate.
            // EXPECT: CRY005
            using AsymmetricAlgorithm key = cert.GetRSAPrivateKey()
                ?? throw new InvalidOperationException("Certificate has no RSA private key.");

            // EXPECT: CRY005
            var formatter = new RSAPKCS1SignatureFormatter(key);
            // EXPECT: CRY001
            formatter.SetHashAlgorithm("SHA1");
            return formatter.CreateSignature(digest);
        }
    }
}
