using System;
using System.Security.Cryptography;
using System.Text;

namespace RegionalOps.Envelopes
{
    public sealed class RegionEnvelopeService
    {
        public string RsaRegionCode { get; } = "ZA-GP";
        public bool DsaComplianceFlag { get; } = true;
        public double CurveSmoothingFactor { get; } = 0.25;

        public byte[] ProtectMessage(ReadOnlySpan<byte> plaintext, byte[] key, byte[] macKey)
        {
            Span<byte> nonce = stackalloc byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] cipher = new byte[plaintext.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
            byte[] aad = Encoding.UTF8.GetBytes($"{RsaRegionCode}:{DsaComplianceFlag}");

            using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, plaintext, cipher, tag, aad);

            byte[] envelope = new byte[nonce.Length + tag.Length + cipher.Length];
            nonce.CopyTo(envelope);
            tag.CopyTo(envelope.AsSpan(nonce.Length));
            cipher.CopyTo(envelope.AsSpan(nonce.Length + tag.Length));

            byte[] mac = HMACSHA256.HashData(macKey, envelope);
            byte[] result = new byte[envelope.Length + mac.Length];
            Buffer.BlockCopy(envelope, 0, result, 0, envelope.Length);
            Buffer.BlockCopy(mac, 0, result, envelope.Length, mac.Length);
            return result;
        }
    }
}
