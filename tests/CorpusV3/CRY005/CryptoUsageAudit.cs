// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace CorpusV3.Cry005.CryptoUsageAuditNs
{
    public sealed record AuditEntry(string Component, string AlgorithmFamily);

    /// <summary>
    /// Post-quantum readiness audit: inspects objects handed over by plugins and reports
    /// which ones are classical asymmetric primitives. It never instantiates a key.
    /// </summary>
    public static class CryptoUsageAudit
    {
        private static readonly Type[] QuantumVulnerable =
        {
            typeof(RSA),
            typeof(DSA),
            typeof(ECDsa),
            typeof(ECDiffieHellman),
        };

        public static IEnumerable<AuditEntry> Inspect(IReadOnlyDictionary<string, object> components)
        {
            foreach (var (name, instance) in components)
            {
                Type? family = QuantumVulnerable.FirstOrDefault(t => t.IsInstanceOfType(instance));
                if (family is not null)
                    yield return new AuditEntry(name, family.Name);
            }
        }

        public static string Summarize(IEnumerable<AuditEntry> entries) =>
            string.Join(Environment.NewLine,
                entries.GroupBy(e => e.AlgorithmFamily)
                       .Select(g => $"{g.Key}: {string.Join(", ", g.Select(e => e.Component))}"));
    }
}
