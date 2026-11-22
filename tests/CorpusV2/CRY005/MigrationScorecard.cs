// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Northwind.Security.Migration;

public sealed record ServiceInventoryItem(string Service, int RsaKeySize, bool UsesEcdsa, bool MigratedToPsk);

public sealed class MigrationScorecard
{
    private readonly byte[] _reportKey;

    public MigrationScorecard(byte[] reportKey) => _reportKey = reportKey;

    public double Progress(IReadOnlyCollection<ServiceInventoryItem> items) =>
        items.Count == 0 ? 1.0 : items.Count(i => i.MigratedToPsk) / (double)items.Count;

    public IEnumerable<string> Laggards(IEnumerable<ServiceInventoryItem> items) =>
        items.Where(i => !i.MigratedToPsk && (i.RsaKeySize > 0 || i.UsesEcdsa))
             .Select(i => $"{i.Service}: RSA-{i.RsaKeySize}{(i.UsesEcdsa ? " + ECDSA" : "")}");

    public string SignedReport(IReadOnlyCollection<ServiceInventoryItem> items)
    {
        string body = string.Create(CultureInfo.InvariantCulture,
            $"progress={Progress(items):P1};laggards={string.Join(",", Laggards(items))}");
        string mac = Convert.ToHexString(HMACSHA256.HashData(_reportKey, Encoding.UTF8.GetBytes(body)));
        return body + ";mac=" + mac;
    }
}
