// EXPECT: NONE
using System;
using System.Collections.Generic;

namespace Corpus.Cry001.AlgorithmBlocklist
{
    /// <summary>Rejects configuration that asks for a broken algorithm.</summary>
    public static class AlgorithmPolicy
    {
        private static readonly HashSet<string> Forbidden = new(StringComparer.OrdinalIgnoreCase)
        {
            "MD5", "SHA1", "DES", "TripleDES", "3DES", "RC2",
        };

        public static void EnsureAllowed(string configuredAlgorithm)
        {
            if (Forbidden.Contains(configuredAlgorithm))
            {
                throw new NotSupportedException(
                    "Algorithm '" + configuredAlgorithm + "' is forbidden (MD5.Create, SHA1.Create, DES.Create are banned).");
            }
        }
    }
}
