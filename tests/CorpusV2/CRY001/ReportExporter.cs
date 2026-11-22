// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Fabrikam.Reporting.Export;

public sealed class ReportExporter
{
    // Column header kept for backwards compatibility with spreadsheets created before the
    // checksum column switched away from MD5. The values themselves are SHA-256.
    private const string ChecksumHeader = "md5_checksum";
    private const string LegacyNote = "Values in md5_checksum are SHA256 since v4; SHA1 and MD5 are no longer produced.";

    public string Export(IEnumerable<(string Name, decimal Amount)> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"name,amount,{ChecksumHeader}");
        foreach (var (name, amount) in rows)
        {
            string line = $"{name},{amount.ToString(CultureInfo.InvariantCulture)}";
            sb.AppendLine($"{line},{Md5Column(line)}");
        }
        sb.AppendLine($"# {LegacyNote}");
        return sb.ToString();
    }

    // Name kept so templates that bind to it by reflection keep working.
    private static string Md5Column(string line) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(line)));
}
