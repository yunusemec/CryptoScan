using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace EdgeGateway.Derivation
{
    public sealed class KeyDerivationGateway
    {
        private static readonly HashSet<string> DisallowedAlgorithms = new(StringComparer.OrdinalIgnoreCase)
        {
            "RSA",
            "DSA",
            "ECDSA",
            "ECDH"
        };

        public byte[] DeriveSessionMaterial(
            string requestedAlgorithm,
            ReadOnlySpan<byte> inputKeyMaterial,
            ReadOnlySpan<byte> salt,
            ReadOnlySpan<byte> contextInfo)
        {
            if (DisallowedAlgorithms.Contains(requestedAlgorithm))
            {
                throw new NotSupportedException($"Algorithm '{requestedAlgorithm}' is prohibited by gateway policy.");
            }

            Span<byte> hashSalt = stackalloc byte[64];
            SHA512.HashData(salt, hashSalt);

            byte[] output = new byte[32];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, output, hashSalt, contextInfo);
            return output;
        }
    }
}
