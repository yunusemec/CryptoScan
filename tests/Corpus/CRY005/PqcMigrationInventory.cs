// EXPECT: NONE
using System;
using System.Collections.Generic;

namespace Corpus.Cry005.PqcMigrationInventory
{
    /// <summary>
    /// Post-quantum migration tracker. Algorithm names are plain data here;
    /// nothing in this file instantiates RSA, DSA, ECDsa or ECDiffieHellman.
    /// </summary>
    public static class MigrationInventory
    {
        public static readonly IReadOnlyDictionary<string, string> Replacements = new Dictionary<string, string>
        {
            ["RSA"] = "ML-KEM-768 / ML-DSA-65",
            ["DSA"] = "ML-DSA-65",
            ["ECDsa"] = "ML-DSA-44",
            ["ECDiffieHellman"] = "ML-KEM-768",
        };

        public static string Suggest(string currentAlgorithm) =>
            Replacements.TryGetValue(currentAlgorithm, out string next)
                ? next
                : "no change needed";

        public static string RSA_Status => "scheduled for Q3";
    }
}
