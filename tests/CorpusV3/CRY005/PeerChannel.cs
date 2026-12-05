using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Cry005.PeerChannelNs
{
    public interface IKeyAgreement : IDisposable
    {
        byte[] PublicKey { get; }
        byte[] DeriveSharedSecret(byte[] peerPublicKey);
    }

    internal sealed class EllipticKeyAgreement : IKeyAgreement
    {
        // EXPECT: CRY005
        private readonly ECDiffieHellman _local = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        public byte[] PublicKey => _local.ExportSubjectPublicKeyInfo();

        public byte[] DeriveSharedSecret(byte[] peerPublicKey)
        {
            // EXPECT: CRY005
            using var peer = ECDiffieHellman.Create();
            peer.ImportSubjectPublicKeyInfo(peerPublicKey, out _);
            return _local.DeriveKeyFromHash(peer.PublicKey, HashAlgorithmName.SHA256);
        }

        public void Dispose() => _local.Dispose();
    }

    public interface IPeerTransport
    {
        Task SendAsync(byte[] data, CancellationToken ct);
        Task<byte[]> ReceiveAsync(CancellationToken ct);
    }

    public sealed class PeerChannel
    {
        private readonly IPeerTransport _transport;
        private readonly Func<IKeyAgreement> _agreementFactory;

        public PeerChannel(IPeerTransport transport, Func<IKeyAgreement>? agreementFactory = null)
        {
            _transport = transport;
            _agreementFactory = agreementFactory ?? (() => new EllipticKeyAgreement());
        }

        public async Task<byte[]> HandshakeAsync(CancellationToken ct)
        {
            using IKeyAgreement agreement = _agreementFactory();
            await _transport.SendAsync(agreement.PublicKey, ct).ConfigureAwait(false);
            byte[] peerKey = await _transport.ReceiveAsync(ct).ConfigureAwait(false);
            return agreement.DeriveSharedSecret(peerKey);
        }
    }
}
