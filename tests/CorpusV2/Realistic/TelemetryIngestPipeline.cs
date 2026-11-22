// EXPECT: NONE
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;

namespace Litware.Telemetry.Ingest;

public sealed record TelemetryEvent(string DeviceId, string Name, double Value, DateTimeOffset Timestamp);

public sealed class IngestOptions
{
    public int PartitionCount { get; set; } = 16;
    public double DebugSampleRate { get; set; } = 0.01;
    public int ChannelCapacity { get; set; } = 10_000;
    public int BatchSize { get; set; } = 500;
}

public interface IPartitionWriter
{
    ValueTask WriteAsync(int partition, IReadOnlyList<TelemetryEvent> batch, CancellationToken ct);
}

internal static class PartitionRouter
{
    // FNV-1a: fast and stable across processes. Only used to spread devices over partitions.
    public static int Route(string deviceId, int partitions)
    {
        uint hash = 2166136261;
        foreach (char c in deviceId)
        {
            hash ^= c;
            hash *= 16777619;
        }
        return (int)(hash % (uint)partitions);
    }
}

internal sealed class Deduplicator
{
    private readonly ConcurrentDictionary<string, byte> _seen = new(StringComparer.Ordinal);

    // Event identity for idempotent retries; SHA-256 keeps collisions out of the picture for billing data.
    public bool FirstTime(TelemetryEvent e)
    {
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(Encoding.UTF8.GetBytes($"{e.DeviceId}|{e.Name}|{e.Timestamp.ToUnixTimeMilliseconds()}|{e.Value:R}"), digest);
        return _seen.TryAdd(Convert.ToHexString(digest), 0);
    }
}

internal sealed class DebugSampler
{
    private readonly double _rate;

    public DebugSampler(double rate) => _rate = rate;

    // Picks a small random subset of events for verbose logging.
    public bool ShouldSample() => Random.Shared.NextDouble() < _rate;
}

public sealed class TelemetryIngestPipeline : IAsyncDisposable
{
    private readonly Channel<TelemetryEvent> _channel;
    private readonly IPartitionWriter _writer;
    private readonly IngestOptions _options;
    private readonly Deduplicator _dedupe = new();
    private readonly DebugSampler _sampler;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _pump;

    public TelemetryIngestPipeline(IPartitionWriter writer, IngestOptions options)
    {
        _writer = writer;
        _options = options;
        _sampler = new DebugSampler(options.DebugSampleRate);
        _channel = Channel.CreateBounded<TelemetryEvent>(new BoundedChannelOptions(options.ChannelCapacity)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
        });
        _pump = Task.Run(() => PumpAsync(_cts.Token));
    }

    public List<TelemetryEvent> Sampled { get; } = new();

    public ValueTask EnqueueAsync(TelemetryEvent e, CancellationToken ct = default) => _channel.Writer.WriteAsync(e, ct);

    private async Task PumpAsync(CancellationToken ct)
    {
        var buffers = new Dictionary<int, List<TelemetryEvent>>();
        await foreach (TelemetryEvent e in _channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
        {
            if (!_dedupe.FirstTime(e))
                continue;
            if (_sampler.ShouldSample())
            {
                lock (Sampled)
                    Sampled.Add(e);
            }

            int partition = PartitionRouter.Route(e.DeviceId, _options.PartitionCount);
            if (!buffers.TryGetValue(partition, out var batch))
                buffers[partition] = batch = new List<TelemetryEvent>();
            batch.Add(e);
            if (batch.Count >= _options.BatchSize)
            {
                await _writer.WriteAsync(partition, batch.ToArray(), ct).ConfigureAwait(false);
                batch.Clear();
            }
        }

        foreach (var (partition, batch) in buffers.Where(b => b.Value.Count > 0))
            await _writer.WriteAsync(partition, batch.ToArray(), CancellationToken.None).ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        _channel.Writer.TryComplete();
        await _pump.ConfigureAwait(false);
        _cts.Dispose();
    }
}
