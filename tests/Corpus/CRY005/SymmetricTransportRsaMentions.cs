// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry005.SymmetricTransportRsaMentions
{
    /// <summary>
    /// Pre-shared-key transport. The old RSA / ECDiffieHellman key exchange
    /// was removed; only the header name survives for compatibility.
    /// </summary>
    public static class PskTransport
    {
        public const string RsaLegacyHeader = "X-Key-Alg: RSA-OAEP";

        public static bool IsLegacyRsaClient(string headerLine) =>
            headerLine.Equals(RsaLegacyHeader, StringComparison.OrdinalIgnoreCase);

        public static byte[] Seal(byte[] preSharedKey, byte[] payload)
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] cipher = new byte[payload.Length];
            byte[] tag = new byte[16];
            using var gcm = new AesGcm(preSharedKey, 16);
            gcm.Encrypt(nonce, payload, cipher, tag);

            byte[] output = new byte[12 + 16 + cipher.Length];
            nonce.CopyTo(output, 0);
            tag.CopyTo(output, 12);
            cipher.CopyTo(output, 28);
            return output;
        }
    }
}
