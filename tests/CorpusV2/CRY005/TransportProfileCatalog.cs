// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;

namespace Contoso.Security.Inventory;

public enum ProfileStatus { Approved, Deprecated, Forbidden }

public sealed record TransportProfile(string Name, string KeyExchange, string Signature, ProfileStatus Status);

public static class TransportProfileCatalog
{
    public static IReadOnlyList<TransportProfile> All { get; } = new[]
    {
        new TransportProfile("legacy-tls12", "ECDHE-P256", "RSA-PSS-2048", ProfileStatus.Deprecated),
        new TransportProfile("partner-2019", "DHE-2048", "DSA-2048", ProfileStatus.Forbidden),
        new TransportProfile("mobile-2021", "ECDH-P384", "ECDSA-P384", ProfileStatus.Deprecated),
        new TransportProfile("internal-psk", "PSK-HKDF-SHA256", "HMAC-SHA256", ProfileStatus.Approved),
        new TransportProfile("pq-hybrid", "X25519MLKEM768", "ML-DSA-65", ProfileStatus.Approved),
    };

    public static IEnumerable<TransportProfile> NeedingMigration() =>
        All.Where(p => p.Status != ProfileStatus.Approved);

    public static string Summary() =>
        string.Join(Environment.NewLine,
            All.Select(p => $"{p.Name,-14} kex={p.KeyExchange,-16} sig={p.Signature,-14} {p.Status}"));
}
