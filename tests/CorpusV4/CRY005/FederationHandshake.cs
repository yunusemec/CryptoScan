using System;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace TrustFederation.Handshake
{
    public sealed record HandshakeBundle(byte[] PeerPublicKey, byte[] TranscriptSignature);

    public sealed class FederationHandshake : IDisposable
    {
        private readonly Lazy<ECDiffieHellman> _ephemeral;

        public FederationHandshake()
        {
            _ephemeral = new Lazy<ECDiffieHellman>(
                () => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256));
        }

        public byte[] DeriveSharedKey(byte[] contextPrepend)
        {
            ECDiffieHellman local = _ephemeral.Value;
            return local.DeriveKeyFromHash(local.PublicKey, HashAlgorithmName.SHA256, contextPrepend, null);
        }

        public Task<HandshakeBundle> SignTranscriptAsync(byte[] transcriptHash)
        {
            using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            byte[] signature = signer.SignHash(transcriptHash);
            byte[] pub = signer.ExportSubjectPublicKeyInfo();
            return Task.FromResult(new HandshakeBundle(pub, signature));
        }

        public void Dispose()
        {
            if (_ephemeral.IsValueCreated)
            {
                _ephemeral.Value.Dispose();
            }
        }
    }
}
