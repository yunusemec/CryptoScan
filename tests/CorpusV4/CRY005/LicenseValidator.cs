using System;
using System.Security.Cryptography;

namespace ProductLicensing.Verification
{
    public sealed class LicenseValidator
    {
        public bool VerifyLicense(ReadOnlySpan<byte> publicKeyDer, byte[] licensePayload, byte[] signature)
        {
            using var verifier = RSA.Create(2048);
            verifier.ImportSubjectPublicKeyInfo(publicKeyDer, out _);
            return verifier.VerifyData(
                licensePayload,
                signature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss);
        }
    }
}
