using System;
using System.Security.Cryptography;

namespace Litware.Transport.Handshake;

public enum SecurityLevel { Standard, High }

public sealed record HandshakeOffer(byte[] PublicKey, SecurityLevel Level);

public sealed class ChannelHandshake : IDisposable
{
    private readonly ECDiffieHellman _local;

    public ChannelHandshake(SecurityLevel level)
    {
        Level = level;
        ECCurve curve = level switch
        {
            SecurityLevel.High => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP256,
        };
        // EXPECT: CRY005
        _local = ECDiffieHellman.Create(curve);
    }

    public SecurityLevel Level { get; }

    public HandshakeOffer Offer() => new(_local.ExportSubjectPublicKeyInfo(), Level);

    public byte[] Complete(HandshakeOffer peer)
    {
        // EXPECT: CRY005
        using ECDiffieHellman remote = ECDiffieHellman.Create();
        remote.ImportSubjectPublicKeyInfo(peer.PublicKey, out _);
        byte[] secret = _local.DeriveKeyFromHash(remote.PublicKey, HashAlgorithmName.SHA256);
        return HKDF.Expand(HashAlgorithmName.SHA256, secret, 32, "channel-key"u8.ToArray());
    }

    public void Dispose() => _local.Dispose();
}
