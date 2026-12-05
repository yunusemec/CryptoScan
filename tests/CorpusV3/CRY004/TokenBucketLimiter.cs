// EXPECT: NONE
using System;

namespace CorpusV3.Cry004.TokenBucketLimiterNs
{
    /// <summary>
    /// Classic token-bucket rate limiter. "Tokens" here are request credits, not credentials.
    /// A small random refill skew prevents synchronized bursts across replicas.
    /// </summary>
    public sealed class TokenBucketLimiter
    {
        private readonly object _gate = new();
        private readonly Random _skew;
        private readonly int _capacity;
        private readonly double _tokensPerSecond;
        private double _tokens;
        private DateTime _lastRefill;

        public TokenBucketLimiter(int capacity, double tokensPerSecond, int? seed = null)
        {
            _capacity = capacity;
            _tokensPerSecond = tokensPerSecond;
            _tokens = capacity;
            _lastRefill = DateTime.UtcNow;
            _skew = seed is int s ? new Random(s) : new Random();
        }

        public bool TryAcquire(int tokens = 1)
        {
            lock (_gate)
            {
                Refill();
                if (_tokens < tokens)
                    return false;
                _tokens -= tokens;
                return true;
            }
        }

        private void Refill()
        {
            DateTime now = DateTime.UtcNow;
            double elapsed = (now - _lastRefill).TotalSeconds;
            double skew = 0.95 + _skew.NextDouble() * 0.1;
            _tokens = Math.Min(_capacity, _tokens + elapsed * _tokensPerSecond * skew);
            _lastRefill = now;
        }
    }
}
