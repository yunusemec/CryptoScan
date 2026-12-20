using System;
using System.Security.Cryptography;

namespace ComplianceVault.Records
{
    public sealed class RecordProtector
    {
        public void ValidateRequestedMode(CipherMode requestedMode)
        {
            if (requestedMode == CipherMode.ECB)
            {
                throw new NotSupportedException("Selected block mode is disallowed by storage policy.");
            }
        }

        public byte[] ProtectRecord(ReadOnlySpan<byte> plaintext, byte[] key, ReadOnlySpan<byte> associatedData)
        {
            Span<byte> nonce = stackalloc byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

            byte[] combined = new byte[nonce.Length + tag.Length + ciphertext.Length];
            nonce.CopyTo(combined);
            tag.CopyTo(combined.AsSpan(nonce.Length));
            ciphertext.CopyTo(combined.AsSpan(nonce.Length + tag.Length));
            return combined;
        }
    }
}
