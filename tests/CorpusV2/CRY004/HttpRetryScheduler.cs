// EXPECT: NONE
using System;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Contoso.Resilience.Retry;

public sealed class HttpRetryScheduler
{
    private readonly int _maxAttempts;
    private readonly TimeSpan _baseDelay;

    public HttpRetryScheduler(int maxAttempts = 5, TimeSpan? baseDelay = null)
    {
        _maxAttempts = maxAttempts;
        _baseDelay = baseDelay ?? TimeSpan.FromMilliseconds(200);
    }

    // "Full jitter" backoff. The randomness only spreads retries over time; it protects nothing.
    public TimeSpan DelayFor(int attempt)
    {
        double ceiling = _baseDelay.TotalMilliseconds * Math.Pow(2, attempt);
        return TimeSpan.FromMilliseconds(Random.Shared.NextDouble() * ceiling);
    }

    public async Task<HttpResponseMessage> SendAsync(Func<Task<HttpResponseMessage>> send, CancellationToken ct = default)
    {
        for (int attempt = 0; ; attempt++)
        {
            HttpResponseMessage response = await send().ConfigureAwait(false);
            if ((int)response.StatusCode < 500 || attempt + 1 >= _maxAttempts)
                return response;
            response.Dispose();
            await Task.Delay(DelayFor(attempt), ct).ConfigureAwait(false);
        }
    }
}
