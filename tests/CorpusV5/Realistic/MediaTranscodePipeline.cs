using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Media.Transcoding.Pipeline;

public sealed record TranscodeJob(
    string AssetId,
    int SegmentIndex,
    int GrainStrength,
    int FrameSeed);

public sealed record MediaSegmentManifest(
    string AssetId,
    int SegmentIndex,
    string ContentHashHex,
    byte[] SegmentSignature,
    bool TelemetrySampled,
    IReadOnlyDictionary<string, string> Headers);

public sealed class FrameDitherProcessor
{
    public void ApplyDitherNoise(byte[] rgbPixels, int strength, int frameSeed)
    {
        if (strength <= 0)
        {
            return;
        }

        var rng = new Random(frameSeed);
        for (int i = 0; i < rgbPixels.Length; i++)
        {
            int delta = rng.Next(-strength, strength + 1);
            rgbPixels[i] = (byte)Math.Clamp(rgbPixels[i] + delta, 0, 255);
        }
    }
}

public sealed class RetryBackoffScheduler
{
    private readonly int _baseMs;
    private readonly int _capMs;
    private readonly double _telemetrySampleRate;

    public RetryBackoffScheduler(int baseMs = 100, int capMs = 5_000, double telemetrySampleRate = 0.05)
    {
        _baseMs = baseMs;
        _capMs = capMs;
        _telemetrySampleRate = telemetrySampleRate;
    }

    public TimeSpan NextDelay(int attempt)
    {
        int upper = Math.Min(_capMs, _baseMs * (1 << Math.Min(attempt, 8)));
        int jitter = Random.Shared.Next(0, Math.Max(1, upper));
        return TimeSpan.FromMilliseconds(jitter);
    }

    public bool ShouldEmitTrace()
    {
        return Random.Shared.NextDouble() < _telemetrySampleRate;
    }
}

public sealed class MediaTranscodePipeline
{
    public const string ContentMd5Header = "Content-MD5";
    public const string SigningKeySetting = "Cdn:SegmentSigningKey";

    private readonly FrameDitherProcessor _ditherProcessor;
    private readonly RetryBackoffScheduler _scheduler;

    public MediaTranscodePipeline(
        FrameDitherProcessor ditherProcessor,
        RetryBackoffScheduler scheduler)
    {
        _ditherProcessor = ditherProcessor ?? throw new ArgumentNullException(nameof(ditherProcessor));
        _scheduler = scheduler ?? throw new ArgumentNullException(nameof(scheduler));
    }

    public async Task<MediaSegmentManifest> ProcessSegmentAsync(
        TranscodeJob job,
        byte[] rawFrameBuffer,
        byte[] signingKey,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(rawFrameBuffer);
        ArgumentNullException.ThrowIfNull(signingKey);

        _ditherProcessor.ApplyDitherNoise(rawFrameBuffer, job.GrainStrength, job.FrameSeed);

        using var stream = new MemoryStream(rawFrameBuffer, writable: false);
        using var sha256 = SHA256.Create();
        byte[] digest = await sha256.ComputeHashAsync(stream, cancellationToken).ConfigureAwait(false);

        byte[] signature = HMACSHA256.HashData(signingKey, rawFrameBuffer);
        bool sampled = _scheduler.ShouldEmitTrace();

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Asset-Id"] = job.AssetId,
            ["X-Key-Config"] = SigningKeySetting,
            ["X-Unused-Legacy-Header"] = ContentMd5Header
        };

        return new MediaSegmentManifest(
            job.AssetId,
            job.SegmentIndex,
            Convert.ToHexString(digest).ToLowerInvariant(),
            signature,
            sampled,
            headers);
    }

    public TimeSpan GetUploadRetryWait(int attempt)
    {
        return _scheduler.NextDelay(attempt);
    }
}
