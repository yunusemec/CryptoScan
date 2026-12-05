// EXPECT: NONE
using System;
using System.Collections.Generic;

namespace CorpusV3.Cry002.UploadInspectorNs
{
    public sealed record InspectionResult(string FileName, int Blocks, int RepeatedBlocks)
    {
        public double RepeatRatio => Blocks == 0 ? 0 : (double)RepeatedBlocks / Blocks;

        /// <summary>High block repetition in a ciphertext strongly suggests the producer used ECB.</summary>
        public bool LooksLikeEcb => Blocks >= 8 && RepeatRatio > 0.05;
    }

    /// <summary>
    /// Inspects customer-uploaded "encrypted" files and flags ones that were probably
    /// produced in ECB mode. Performs no encryption or decryption itself.
    /// </summary>
    public static class UploadInspector
    {
        private const int BlockBytes = 16;

        public static InspectionResult Inspect(string fileName, ReadOnlySpan<byte> content)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            int blocks = 0, repeats = 0;
            for (int offset = 0; offset + BlockBytes <= content.Length; offset += BlockBytes)
            {
                blocks++;
                if (!seen.Add(Convert.ToHexString(content.Slice(offset, BlockBytes))))
                    repeats++;
            }
            return new InspectionResult(fileName, blocks, repeats);
        }

        public static string Explain(this InspectionResult r) => r.LooksLikeEcb
            ? $"{r.FileName}: {r.RepeatedBlocks}/{r.Blocks} repeated blocks - re-encrypt with AES-GCM."
            : $"{r.FileName}: no ECB pattern detected.";
    }
}
