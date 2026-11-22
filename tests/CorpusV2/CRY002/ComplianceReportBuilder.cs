// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Woodgrove.Compliance.Reports;

public sealed record ModeFinding(CipherMode Mode, string Verdict);

public sealed class ComplianceReportBuilder
{
    private static readonly IReadOnlyDictionary<CipherMode, string> Verdicts = new Dictionary<CipherMode, string>
    {
        [CipherMode.CBC] = "acceptable with a random IV and a MAC",
        [CipherMode.ECB] = "forbidden: identical blocks produce identical ciphertext",
        [CipherMode.CFB] = "acceptable for streaming",
        [CipherMode.CTS] = "not available on this platform",
        [CipherMode.OFB] = "not available on this platform",
    };

    public IReadOnlyList<ModeFinding> Assess(IEnumerable<CipherMode> observed) =>
        observed.Distinct()
                .OrderBy(m => m.ToString(), StringComparer.Ordinal)
                .Select(m => new ModeFinding(m, Verdicts.TryGetValue(m, out var verdict) ? verdict : "unknown"))
                .ToList();

    public string Render(IEnumerable<CipherMode> observed)
    {
        var sb = new StringBuilder("Cipher mode assessment").AppendLine();
        foreach (ModeFinding finding in Assess(observed))
            sb.Append("- ").Append(finding.Mode).Append(": ").AppendLine(finding.Verdict);
        return sb.ToString();
    }

    public static IEnumerable<CipherMode> AllKnownModes() => Enum.GetValues<CipherMode>();
}
