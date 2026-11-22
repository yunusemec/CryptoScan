// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.EcbRejectingGuard
{
    /// <summary>
    /// Applies a caller-requested mode but refuses ECB. The enum member
    /// CipherMode.ECB appears only in the comparison that rejects it.
    /// </summary>
    public static class ModeGuard
    {
        public static void Apply(SymmetricAlgorithm algo, CipherMode requested)
        {
            if (requested == CipherMode.ECB)
            {
                throw new CryptographicException("ECB mode is not allowed.");
            }
            algo.Mode = requested;
        }

        public static CipherMode Parse(string name) => name.ToUpperInvariant() switch
        {
            "CBC" => CipherMode.CBC,
            "CFB" => CipherMode.CFB,
            "ECB" => throw new NotSupportedException("ECB requested from config"),
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };
    }
}
