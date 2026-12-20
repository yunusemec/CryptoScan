using System;
using System.Security.Cryptography;

namespace MeshLink.Channels
{
    public abstract class ChannelKeyExchange
    {
        protected abstract ECDiffieHellman BuildAgreement();

        public byte[] DeriveChannelSecret()
        {
            using var agreement = BuildAgreement();
            return agreement.DeriveKeyFromHash(agreement.PublicKey, HashAlgorithmName.SHA256);
        }
    }

    public sealed class PeerChannelNegotiator : ChannelKeyExchange
    {
        protected override ECDiffieHellman BuildAgreement() => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
    }
}
