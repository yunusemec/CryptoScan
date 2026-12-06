using System;
using System.Collections.Generic;

namespace Adventure.Resilience.Telemetry;

public sealed record SyntheticOrder(int OrderNumber, decimal TotalAmount, string RegionCode);

public sealed class BackoffTelemetryClient
{
    private static readonly string[] Regions = ["EU", "NA", "APAC", "LATAM"];

    public TimeSpan ComputeRetryDelay(int attempt, int baseDelayMs, int maxDelayMs)
    {
        int ceiling = Math.Min(maxDelayMs, baseDelayMs * (1 << Math.Min(attempt, 10)));
        int jitterMs = Random.Shared.Next(0, Math.Max(1, ceiling));
        return TimeSpan.FromMilliseconds(jitterMs);
    }

    public bool ShouldSampleTrace(double sampleRate)
    {
        return Random.Shared.NextDouble() < sampleRate;
    }

    public void ShuffleEndpoints(IList<string> endpoints)
    {
        for (int i = endpoints.Count - 1; i > 0; i--)
        {
            int j = Random.Shared.Next(i + 1);
            (endpoints[i], endpoints[j]) = (endpoints[j], endpoints[i]);
        }
    }

    public IReadOnlyList<SyntheticOrder> GenerateBenchmarkOrders(int count, int seed)
    {
        var rng = new Random(seed);
        var list = new List<SyntheticOrder>(count);
        for (int i = 0; i < count; i++)
        {
            decimal amount = rng.Next(500, 50_000) / 100m;
            string region = Regions[rng.Next(Regions.Length)];
            list.Add(new SyntheticOrder(10_000 + i, amount, region));
        }

        return list;
    }
}
