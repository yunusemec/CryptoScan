using System;
using System.Collections.Generic;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Realistic.Webhooks
{
    public sealed class WebhookOptions
    {
        public string? SigningSecret { get; set; }
        public int MaxAttempts { get; set; } = 4;
        public TimeSpan BaseDelay { get; set; } = TimeSpan.FromSeconds(1);
    }

    public sealed record WebhookEvent(string Type, object Data)
    {
        public string Id { get; } = Guid.NewGuid().ToString("N");
        public DateTimeOffset CreatedAt { get; } = DateTimeOffset.UtcNow;
    }

    public sealed record DeliveryAttempt(string EventId, Uri Endpoint, int Attempt, int? StatusCode, TimeSpan Elapsed);

    public interface IWebhookSigner
    {
        string Sign(long timestamp, string body);
    }

    internal sealed class HmacWebhookSigner : IWebhookSigner
    {
        private readonly byte[] _secret;

        public HmacWebhookSigner(WebhookOptions options)
        {
            // fallback so local development works without configuration
            // EXPECT: CRY003
            string secret = options.SigningSecret ?? "whsec_9c1f0b7e4a2d4d61a7e3c2b8f5d0e6a1";
            _secret = Encoding.UTF8.GetBytes(secret);
        }

        public string Sign(long timestamp, string body)
        {
            byte[] mac = HMACSHA256.HashData(_secret, Encoding.UTF8.GetBytes($"{timestamp}.{body}"));
            return $"t={timestamp},v1={Convert.ToHexString(mac).ToLowerInvariant()}";
        }
    }

    public sealed class WebhookDispatcher
    {
        private readonly HttpClient _http;
        private readonly IWebhookSigner _signer;
        private readonly WebhookOptions _options;
        private readonly Random _jitter = new();
        private readonly List<DeliveryAttempt> _log = new();

        public event Action<DeliveryAttempt>? AttemptCompleted;

        public WebhookDispatcher(HttpClient http, WebhookOptions options, IWebhookSigner? signer = null)
        {
            _http = http;
            _options = options;
            _signer = signer ?? new HmacWebhookSigner(options);
        }

        public IReadOnlyList<DeliveryAttempt> Log => _log;

        public async Task<bool> DispatchAsync(Uri endpoint, WebhookEvent evt, CancellationToken ct = default)
        {
            string body = JsonSerializer.Serialize(new { id = evt.Id, type = evt.Type, created = evt.CreatedAt, data = evt.Data });

            for (int attempt = 1; attempt <= _options.MaxAttempts; attempt++)
            {
                long ts = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json"),
                };
                request.Headers.Add("X-Signature", _signer.Sign(ts, body));
                request.Headers.Add("X-Event-Id", evt.Id);

                var started = DateTimeOffset.UtcNow;
                int? status = null;
                try
                {
                    using HttpResponseMessage response = await _http.SendAsync(request, ct).ConfigureAwait(false);
                    status = (int)response.StatusCode;
                    if (response.IsSuccessStatusCode)
                    {
                        Record(new DeliveryAttempt(evt.Id, endpoint, attempt, status, DateTimeOffset.UtcNow - started));
                        return true;
                    }
                }
                catch (HttpRequestException)
                {
                    // network failure: fall through to retry
                }

                Record(new DeliveryAttempt(evt.Id, endpoint, attempt, status, DateTimeOffset.UtcNow - started));
                double backoff = _options.BaseDelay.TotalMilliseconds * Math.Pow(2, attempt - 1);
                await Task.Delay(TimeSpan.FromMilliseconds(backoff + _jitter.Next(0, 500)), ct).ConfigureAwait(false);
            }

            return false;
        }

        private void Record(DeliveryAttempt attempt)
        {
            _log.Add(attempt);
            AttemptCompleted?.Invoke(attempt);
        }
    }
}
