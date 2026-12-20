using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace HorizonAuth.OAuth
{
    public sealed record DeviceGrantRecord(
        string DeviceCode,
        string UserCode,
        string ClientId,
        string Scope,
        DateTimeOffset ExpiresAt);

    public sealed record IssuedSession(
        string SessionId,
        string Subject,
        string SignedAccessToken,
        DateTimeOffset ExpiresAt);

    public sealed class TokenSigningOptions
    {
        public const string TokenHeaderName = "Authorization";
        public const string ClientSecretParam = "client_secret";
        public const string RefreshTokenCookie = "__Host-refresh";

        public string Issuer { get; init; } = "https://auth.horizon.example";
        public TimeSpan DeviceGrantLifetime { get; init; } = TimeSpan.FromMinutes(15);
        public TimeSpan SessionLifetime { get; init; } = TimeSpan.FromHours(8);
    }

    public sealed class SessionRegistry
    {
        private readonly ConcurrentDictionary<string, IssuedSession> _sessions = new();

        public void Register(IssuedSession session, IDictionary<string, string> responseHeaders)
        {
            _sessions[session.SessionId] = session;
            responseHeaders["Set-Cookie"] = $"__Host-session={session.SessionId}; Path=/; HttpOnly; Secure";
        }

        public bool TryLookup(string sessionId, out IssuedSession? session)
        {
            if (_sessions.TryGetValue(sessionId, out session) && session.ExpiresAt > DateTimeOffset.UtcNow)
            {
                return true;
            }

            session = null;
            return false;
        }
    }

    public sealed class OAuthDeviceGateway : IDisposable
    {
        private static readonly char[] AllowedChars = "BCDFGHJKLMNPQRSTVWXZ".ToCharArray();

        private readonly TokenSigningOptions _options;
        private readonly SessionRegistry _registry;
        private readonly Random _picker = new();
        private readonly ConcurrentDictionary<string, DeviceGrantRecord> _grants = new();
        private readonly ECDsa _signingKey;

        public OAuthDeviceGateway(TokenSigningOptions options, SessionRegistry registry)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _registry = registry ?? throw new ArgumentNullException(nameof(registry));
            _signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        }

        public Task<DeviceGrantRecord> StartDeviceFlowAsync(string clientId, string scope)
        {
            string deviceCode = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            char[] letters = _picker.GetItems(AllowedChars, 8);
            string formatted = $"{new string(letters, 0, 4)}-{new string(letters, 4, 4)}";

            var record = new DeviceGrantRecord(
                DeviceCode: deviceCode,
                UserCode: formatted,
                ClientId: clientId,
                Scope: scope,
                ExpiresAt: DateTimeOffset.UtcNow.Add(_options.DeviceGrantLifetime));

            _grants[deviceCode] = record;
            return Task.FromResult(record);
        }

        public IssuedSession CompleteDeviceFlow(
            string deviceCode,
            string subject,
            IDictionary<string, string> responseHeaders)
        {
            if (!_grants.TryRemove(deviceCode, out DeviceGrantRecord? grant) || grant.ExpiresAt < DateTimeOffset.UtcNow)
            {
                throw new InvalidOperationException("Device authorization record is missing or expired.");
            }

            byte[] raw = new byte[24];
            Random.Shared.NextBytes(raw);
            string sessionHandle = Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');

            DateTimeOffset expires = DateTimeOffset.UtcNow.Add(_options.SessionLifetime);
            string token = BuildSignedToken(subject, grant.Scope, expires);
            var session = new IssuedSession(sessionHandle, subject, token, expires);
            _registry.Register(session, responseHeaders);
            return session;
        }

        public TimeSpan ComputeWebhookRetryDelay(int attempt)
        {
            double baseMs = 250.0 * Math.Pow(2, Math.Min(attempt, 6));
            double jitter = 0.75 + 0.5 * Random.Shared.NextDouble();
            return TimeSpan.FromMilliseconds(baseMs * jitter);
        }

        private string BuildSignedToken(string subject, string scope, DateTimeOffset expiresAt)
        {
            string body = $"{_options.Issuer}|{subject}|{scope}|{expiresAt.ToUnixTimeSeconds()}";
            string encodedBody = Convert.ToBase64String(Encoding.UTF8.GetBytes(body));
            byte[] sig = _signingKey.SignData(Encoding.UTF8.GetBytes(encodedBody), HashAlgorithmName.SHA256);
            return $"{encodedBody}.{Convert.ToBase64String(sig)}";
        }

        public void Dispose()
        {
            _signingKey.Dispose();
        }
    }
}
