using System;
using System.Security.Cryptography;

namespace Tailspin.Licensing.Signing;

public sealed class LicenseSigner
{
    public byte[] SignLicense(byte[] licensePayload)
    {
        ArgumentNullException.ThrowIfNull(licensePayload);

        using var rsa = RSA.Create(2048);
        return rsa.SignData(licensePayload, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }
}
