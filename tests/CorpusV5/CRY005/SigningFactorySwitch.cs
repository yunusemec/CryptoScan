using System;
using System.Security.Cryptography;

namespace Tailspin.Federation.Factories;

public enum SignatureProfile
{
    FederalDss,
    EllipticP256
}

public sealed class SigningFactorySwitch
{
    public AsymmetricAlgorithm CreateAlgorithm(SignatureProfile profile) => profile switch
    {
        SignatureProfile.FederalDss => DSA.Create(2048),
        SignatureProfile.EllipticP256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        _ => throw new ArgumentOutOfRangeException(nameof(profile))
    };

    public byte[] SignAssertion(SignatureProfile profile, byte[] assertionBytes)
    {
        using AsymmetricAlgorithm algorithm = CreateAlgorithm(profile);
        return algorithm switch
        {
            DSA dsa => dsa.SignData(assertionBytes, HashAlgorithmName.SHA256),
            ECDsa ecdsa => ecdsa.SignData(assertionBytes, HashAlgorithmName.SHA256),
            _ => throw new InvalidOperationException("Unsupported algorithm instance.")
        };
    }
}
