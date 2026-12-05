// EXPECT: NONE
using System;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Cry004.RetryPolicyNs
{
    public sealed class RetryPolicy
    {
        private readonly Random _jitter = new();
        private readonly int _maxAttempts;
        private readonly TimeSpan _baseDelay;

        public RetryPolicy(int maxAttempts = 5, TimeSpan? baseDelay = null)
        {
            _maxAttempts = maxAttempts;
            _baseDelay = baseDelay ?? TimeSpan.FromMilliseconds(200);
        }

        public async Task<T> ExecuteAsync<T>(Func<CancellationToken, Task<T>> action, CancellationToken token)
        {
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    return await action(token).ConfigureAwait(false);
                }
                catch (Exception) when (attempt < _maxAttempts && !token.IsCancellationRequested)
                {
                    double factor = Math.Pow(2, attempt - 1);
                    int jitterMs = _jitter.Next(0, (int)_baseDelay.TotalMilliseconds);
                    await Task.Delay(TimeSpan.FromMilliseconds(_baseDelay.TotalMilliseconds * factor + jitterMs), token)
                        .ConfigureAwait(false);
                }
            }
        }
    }
}
