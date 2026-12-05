// EXPECT: NONE
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CorpusV3.Cry001.ComplianceScanReportNs
{
    public enum WeakPrimitive
    {
        MD5,
        SHA1,
        DES,
        TripleDES,
        RC2,
        HMACMD5,
    }

    public sealed record Finding(string Service, WeakPrimitive Primitive, int Occurrences);

    /// <summary>Renders findings collected by an external inventory job. Performs no cryptography.</summary>
    public sealed class ComplianceScanReport
    {
        private readonly List<Finding> _findings = new();

        public void Add(Finding finding) => _findings.Add(finding);

        public string Render()
        {
            var sb = new StringBuilder();
            foreach (var group in _findings.GroupBy(f => f.Primitive).OrderByDescending(g => g.Sum(f => f.Occurrences)))
            {
                sb.AppendLine($"{group.Key}: {group.Sum(f => f.Occurrences)} occurrence(s)");
                foreach (var f in group)
                    sb.AppendLine($"  - {f.Service} -> replace with {Recommend(f.Primitive)}");
            }
            return sb.ToString();
        }

        private static string Recommend(WeakPrimitive p) => p switch
        {
            WeakPrimitive.MD5 or WeakPrimitive.SHA1 => "SHA-256",
            WeakPrimitive.HMACMD5 => "HMAC-SHA256",
            _ => "AES-GCM",
        };
    }
}
