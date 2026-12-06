using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace AuditChain.Consensus
{
    public sealed record LedgerBlock(
        long Height,
        string PreviousHash,
        IReadOnlyList<string> Entries,
        DateTimeOffset Timestamp);

    public sealed record PeerHandshakeResult(
        string PeerNodeId,
        byte[] SessionKey,
        byte[] LocalPublicKey);

    public sealed class ChannelAgreementFactory : IDisposable
    {
        private readonly Lazy<ECDiffieHellman> _nodeAgreement = new(
            () => ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384));

        public PeerHandshakeResult EstablishChannel(string peerNodeId, byte[] transcriptContext)
        {
            ECDiffieHellman agreement = _nodeAgreement.Value;
            byte[] derived = agreement.DeriveKeyFromHash(
                agreement.PublicKey,
                HashAlgorithmName.SHA256,
                transcriptContext,
                null);

            byte[] exported = agreement.ExportSubjectPublicKeyInfo();
            return new PeerHandshakeResult(peerNodeId, derived, exported);
        }

        public void Dispose()
        {
            if (_nodeAgreement.IsValueCreated)
            {
                _nodeAgreement.Value.Dispose();
            }
        }
    }

    public sealed class FederatedLedgerNode
    {
        public const string PeerAuthTokenHeader = "X-Peer-Token";
        public const string NodeSecretSetting = "Ledger:NodeAuthSecret";

        private readonly ChannelAgreementFactory _agreementFactory;

        public FederatedLedgerNode(ChannelAgreementFactory agreementFactory)
        {
            _agreementFactory = agreementFactory ?? throw new ArgumentNullException(nameof(agreementFactory));
        }

        public string ComputeMerkleRoot(LedgerBlock block)
        {
            if (block.Entries.Count == 0)
            {
                return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(block.PreviousHash))).ToLowerInvariant();
            }

            List<byte[]> layer = block.Entries
                .Select(entry => SHA256.HashData(Encoding.UTF8.GetBytes(entry)))
                .ToList();

            while (layer.Count > 1)
            {
                var next = new List<byte[]>((layer.Count + 1) / 2);
                for (int i = 0; i < layer.Count; i += 2)
                {
                    byte[] left = layer[i];
                    byte[] right = i + 1 < layer.Count ? layer[i + 1] : left;
                    byte[] combined = new byte[left.Length + right.Length];
                    Buffer.BlockCopy(left, 0, combined, 0, left.Length);
                    Buffer.BlockCopy(right, 0, combined, left.Length, right.Length);
                    next.Add(SHA256.HashData(combined));
                }

                layer = next;
            }

            return Convert.ToHexString(layer[0]).ToLowerInvariant();
        }

        public string[] SelectGossipTargets(string[] knownPeers, int fanout)
        {
            string[] copy = (string[])knownPeers.Clone();
            Random.Shared.Shuffle(copy);
            int take = Math.Min(Math.Max(fanout, 0), copy.Length);
            return copy[..take];
        }

        public byte[] SealBlockForPeer(string peerNodeId, LedgerBlock block)
        {
            string root = ComputeMerkleRoot(block);
            byte[] context = Encoding.UTF8.GetBytes($"{peerNodeId}|{block.Height}|{root}");
            PeerHandshakeResult handshake = _agreementFactory.EstablishChannel(peerNodeId, context);

            byte[] payload = Encoding.UTF8.GetBytes($"{block.Height}:{block.PreviousHash}:{root}");
            Span<byte> nonce = stackalloc byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] cipher = new byte[payload.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
            using var gcm = new AesGcm(handshake.SessionKey, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, payload, cipher, tag);

            byte[] packet = new byte[nonce.Length + tag.Length + cipher.Length];
            nonce.CopyTo(packet);
            tag.CopyTo(packet.AsSpan(nonce.Length));
            cipher.CopyTo(packet.AsSpan(nonce.Length + tag.Length));
            return packet;
        }
    }
}
