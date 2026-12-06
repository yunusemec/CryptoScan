using System;

namespace ServiceMesh.Resilience
{
    public sealed class HttpRetryScheduler
    {
        public const string ApiKeyHeader = "X-Trace-Key";

        public TimeSpan ComputeBackoffDelay(int attempt, TimeSpan baseDelay, TimeSpan maxDelay)
        {
            double ceilingMs = Math.Min(maxDelay.TotalMilliseconds, baseDelay.TotalMilliseconds * Math.Pow(2, attempt));
            double jitteredMs = ceilingMs * (0.5 + 0.5 * Random.Shared.NextDouble());
            return TimeSpan.FromMilliseconds(jitteredMs);
        }

        public bool ShouldSampleTrace(int percentage)
        {
            int clamped = Math.Clamp(percentage, 0, 100);
            return Random.Shared.Next(100) < clamped;
        }
    }
}
