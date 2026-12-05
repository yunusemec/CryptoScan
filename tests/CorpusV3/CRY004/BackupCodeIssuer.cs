using System;
using System.Collections.Generic;
using System.Linq;

namespace CorpusV3.Cry004.BackupCodeIssuerNs
{
    public sealed class BackupCodeIssuer
    {
        private static readonly Lazy<Random> Generator = new(() => new Random(), isThreadSafe: true);

        public int CodeCount { get; init; } = 10;

        public IReadOnlyList<string> IssueFor(string userId) =>
            Codes().Take(CodeCount).Select(c => $"{c[..4]}-{c[4..]}").ToList();

        private static IEnumerable<string> Codes()
        {
            var seen = new HashSet<string>();
            while (true)
            {
                // EXPECT: CRY004
                string candidate = Generator.Value.Next(0, 100_000_000).ToString("D8");
                if (seen.Add(candidate))
                    yield return candidate;
            }
        }
    }
}
