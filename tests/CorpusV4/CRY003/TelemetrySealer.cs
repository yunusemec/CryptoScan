using System;
using System.Linq;
using System.Security.Cryptography;

namespace SensorGrid.Telemetry
{
    public sealed class TelemetrySealer
    {
        private static readonly byte[] SegmentA = { 0x14, 0x7A, 0xC3, 0x51, 0x88, 0x0E, 0x9B, 0x42, 0x6F, 0xD1, 0x3A };
        private static readonly byte[] SegmentB = { 0x90, 0x2C, 0xE7, 0x4B, 0x19, 0xF5, 0x63, 0xA8, 0x0D, 0x74, 0x5E };
        private static readonly byte[] SegmentC = { 0xB2, 0x31, 0x8C, 0x6A, 0xF0, 0x45, 0x1D, 0x99, 0x27, 0xE4 };

        public byte[] SealReading(ReadOnlySpan<byte> reading)
        {
            byte[] assembledKey = SegmentA.Concat(SegmentB).Concat(SegmentC).ToArray();
            byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
            byte[] ciphertext = new byte[reading.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(assembledKey, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, reading, ciphertext, tag);

            byte[] output = new byte[nonce.Length + tag.Length + ciphertext.Length];
            Buffer.BlockCopy(nonce, 0, output, 0, nonce.Length);
            Buffer.BlockCopy(tag, 0, output, nonce.Length, tag.Length);
            Buffer.BlockCopy(ciphertext, 0, output, nonce.Length + tag.Length, ciphertext.Length);
            return output;
        }
    }
}
