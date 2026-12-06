using System;
using System.Security.Cryptography;

namespace StorageMesh.Packets
{
    public sealed class VaultPacketBuilder
    {
        private static readonly byte[] EnvelopeKey = new byte[]
        {
            0x41, 0x9C, 0x2F, 0x84, 0x17, 0xD0, 0x5E, 0xA3,
            0x6B, 0x12, 0xF8, 0x39, 0xC4, 0x71, 0x05, 0xE6,
            0x8D, 0x34, 0x9A, 0x52, 0xB7, 0x60, 0x1E, 0xC9,
            0x23, 0xAF, 0x48, 0x7D, 0x0C, 0x95, 0xE1, 0x56
        };

        public byte[] BuildPacket(ReadOnlySpan<byte> plaintext)
        {
            byte[] nonce = new byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(EnvelopeKey, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, plaintext, ciphertext, tag);

            byte[] packet = new byte[nonce.Length + tag.Length + ciphertext.Length];
            nonce.CopyTo(packet, 0);
            tag.CopyTo(packet, nonce.Length);
            ciphertext.CopyTo(packet, nonce.Length + tag.Length);
            return packet;
        }
    }
}
