using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Tailspin.Analytics.Regional;

public sealed record RsaMetrics(string RegionCode, decimal GrossRevenue, int UnitCount);
public sealed record DsaReport(DateOnly SettlementDate, decimal NetTotal);
public sealed record EcdhBatch(string HubCode, int ParcelCount);

public sealed class RegionalSalesAggregator
{
    public (DsaReport Summary, byte[] Digest) CompileDailyReport(
        DateOnly date,
        IEnumerable<RsaMetrics> regionalSales,
        IEnumerable<EcdhBatch> eastCoastBatches)
    {
        decimal totalRevenue = regionalSales.Sum(item => item.GrossRevenue);
        int totalParcels = eastCoastBatches.Sum(batch => batch.ParcelCount);
        var report = new DsaReport(date, totalRevenue);

        string canonical = $"{date:yyyy-MM-dd}|{totalRevenue:F2}|{totalParcels}";
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return (report, digest);
    }
}
