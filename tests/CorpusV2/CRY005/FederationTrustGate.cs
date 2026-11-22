using System;
using System.Security.Cryptography;
using System.Text;

namespace Woodgrove.Federation.Trust;

public abstract class TrustAnchor
{
    protected TrustAnchor(string issuer) => Issuer = issuer;

    public string Issuer { get; }

    public bool Accept(byte[] publicKeyInfo, string assertion, byte[] signature) =>
        !string.IsNullOrEmpty(assertion) && VerifyCore(publicKeyInfo, Encoding.UTF8.GetBytes(assertion), signature);

    protected abstract bool VerifyCore(byte[] publicKeyInfo, byte[] data, byte[] signature);
}

public sealed class SharedKeyAnchor : TrustAnchor
{
    private readonly byte[] _sharedKey;

    public SharedKeyAnchor(string issuer, byte[] sharedKey) : base(issuer) => _sharedKey = sharedKey;

    protected override bool VerifyCore(byte[] publicKeyInfo, byte[] data, byte[] signature) =>
        CryptographicOperations.FixedTimeEquals(HMACSHA256.HashData(_sharedKey, data), signature);
}

public sealed class PartnerDirectoryAnchor : TrustAnchor
{
    public PartnerDirectoryAnchor() : base("partner-directory") { }

    protected override bool VerifyCore(byte[] publicKeyInfo, byte[] data, byte[] signature)
    {
        // EXPECT: CRY005
        using DSA verifier = DSA.Create();
        verifier.ImportSubjectPublicKeyInfo(publicKeyInfo, out _);
        return verifier.VerifyData(data, signature, HashAlgorithmName.SHA256);
    }
}

public sealed class FederationTrustGate
{
    private readonly TrustAnchor[] _anchors;

    public FederationTrustGate(params TrustAnchor[] anchors) => _anchors = anchors;

    public bool IsTrusted(string issuer, byte[] publicKeyInfo, string assertion, byte[] signature) =>
        Array.Find(_anchors, a => a.Issuer == issuer)?.Accept(publicKeyInfo, assertion, signature) ?? false;
}
