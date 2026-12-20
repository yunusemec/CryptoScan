using System;
using System.Security.Cryptography;

namespace Tailspin.Channels.Agreement;

public interface IPeerAgreement : IDisposable
{
    byte[] ExportPublicMaterial();
    byte[] DeriveSessionKey(ECDiffieHellmanPublicKey peerPublicKey);
}

public sealed class EllipticPeerAgreement : IPeerAgreement
{
    private readonly Lazy<ECDiffieHellman> _localParty = new(
        () => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384));

    public byte[] ExportPublicMaterial()
    {
        return _localParty.Value.PublicKey.ExportSubjectPublicKeyInfo();
    }

    public byte[] DeriveSessionKey(ECDiffieHellmanPublicKey peerPublicKey)
    {
        ArgumentNullException.ThrowIfNull(peerPublicKey);
        return _localParty.Value.DeriveKeyFromHash(peerPublicKey, HashAlgorithmName.SHA256);
    }

    public void Dispose()
    {
        if (_localParty.IsValueCreated)
        {
            _localParty.Value.Dispose();
        }
    }
}
