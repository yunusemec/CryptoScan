using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PulseMetrics.Ingestion
{
    public sealed record MetricEnvelope(
        string DeviceId,
        long SequenceNumber,
        string MetricName,
        double Value,
        DateTimeOffset RecordedAt);

    public sealed record IngestSummary(
        int AcceptedCount,
        int SampledCount,
        string BatchSha256,
        string GatewayTag);

    public sealed class TelemetryIngestOptions
    {
        public const string IngestKeyHeader = "X-Ingest-Key";
        public const string SecretNameConfig = "Telemetry:SigningSecretRef";

        public int SamplePercent { get; init; } = 10;
        public int MaxBatchSize { get; init; } = 500;
    }

    public sealed class TelemetryIngestWorker
    {
        private readonly TelemetryIngestOptions _options;
        private readonly List<MetricEnvelope> _sampledBuffer = new();

        public TelemetryIngestWorker(TelemetryIngestOptions options)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
        }

        public Task<IngestSummary> ProcessBatchAsync(
            IReadOnlyList<MetricEnvelope> items,
            IReadOnlyDictionary<string, string> headers,
            CancellationToken cancellationToken = default)
        {
            if (items.Count > _options.MaxBatchSize)
            {
                throw new ArgumentOutOfRangeException(nameof(items), "Batch exceeds configured limit.");
            }

            _ = headers.TryGetValue(TelemetryIngestOptions.IngestKeyHeader, out string? sourceName);
            var canonical = new StringBuilder();
            canonical.AppendLine(sourceName ?? "untagged");

            int sampled = 0;
            foreach (MetricEnvelope item in items)
            {
                cancellationToken.ThrowIfCancellationRequested();
                canonical.AppendLine($"{item.DeviceId}|{item.SequenceNumber}|{item.MetricName}|{item.Value:G17}");
                if (ShouldKeepDiagnosticSample())
                {
                    _sampledBuffer.Add(item);
                    sampled++;
                }
            }

            byte[] canonicalBytes = Encoding.UTF8.GetBytes(canonical.ToString());
            string batchSha256 = Convert.ToHexString(SHA256.HashData(canonicalBytes)).ToLowerInvariant();
            string gatewayTag = ComputeCompatibilityTag(canonicalBytes);

            return Task.FromResult(new IngestSummary(items.Count, sampled, batchSha256, gatewayTag));
        }

        public IReadOnlyList<MetricEnvelope> DrainSamples()
        {
            var copy = _sampledBuffer.ToArray();
            _sampledBuffer.Clear();
            return copy;
        }

        private bool ShouldKeepDiagnosticSample()
        {
            int threshold = Math.Clamp(_options.SamplePercent, 0, 100);
            return Random.Shared.Next(100) < threshold;
        }

        private static string ComputeCompatibilityTag(byte[] payload)
        {
            using var mac = new HMACSHA1(new byte[20]);
            byte[] tag = mac.ComputeHash(payload);
            return Convert.ToHexString(tag).ToLowerInvariant();
        }
    }
}
