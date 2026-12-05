// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;

namespace CorpusV3.Cry005.RsaKeyRotationReminderNs
{
    public sealed record ManagedKey(string Alias, string Algorithm, DateOnly CreatedOn, int MaxAgeDays);

    /// <summary>
    /// Sends reminders for keys stored in the external HSM inventory. Only metadata
    /// (alias, algorithm label, dates) is handled here; no key material is touched.
    /// </summary>
    public sealed class RsaKeyRotationReminder
    {
        private readonly Func<DateOnly> _today;

        public RsaKeyRotationReminder(Func<DateOnly> today) => _today = today;

        public IEnumerable<string> DueReminders(IEnumerable<ManagedKey> inventory) =>
            inventory
                .Where(k => k.Algorithm.StartsWith("RSA", StringComparison.OrdinalIgnoreCase)
                            || k.Algorithm.StartsWith("ECDSA", StringComparison.OrdinalIgnoreCase))
                .Where(k => k.CreatedOn.AddDays(k.MaxAgeDays) <= _today().AddDays(14))
                .OrderBy(k => k.CreatedOn)
                .Select(k => $"Key '{k.Alias}' ({k.Algorithm}) expires on {k.CreatedOn.AddDays(k.MaxAgeDays):yyyy-MM-dd}; plan PQC migration.");
    }
}
