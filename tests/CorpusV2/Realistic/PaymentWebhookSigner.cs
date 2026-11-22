using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Tailspin.Payments.Webhooks;

public sealed class WebhookOptions
{
    public string SigningSecret { get; set; }
    public bool IncludeLegacySignature { get; set; } = true;
    public TimeSpan Tolerance { get; set; } = TimeSpan.FromMinutes(5);
}

public sealed record WebhookEvent(string Id, string Type, decimal Amount, string Currency, DateTimeOffset CreatedAt);

public sealed record SignedDelivery(string Body, IReadOnlyDictionary<string, string> Headers);

internal static class EventSerializer
{
    public static string Serialize(WebhookEvent e) =>
        string.Create(CultureInfo.InvariantCulture,
            $"{{\"id\":\"{e.Id}\",\"type\":\"{e.Type}\",\"amount\":{e.Amount},\"currency\":\"{e.Currency}\",\"created\":{e.CreatedAt.ToUnixTimeSeconds()}}}");
}

internal sealed class SecretResolver
{
    // EXPECT: CRY003
    private const string SandboxFallbackSecret = "whsec_sandbox_4f1c9a7e2b6d8035";

    private readonly WebhookOptions _options;

    public SecretResolver(WebhookOptions options) => _options = options;

    public byte[] Current() =>
        Encoding.UTF8.GetBytes(string.IsNullOrWhiteSpace(_options.SigningSecret) ? SandboxFallbackSecret : _options.SigningSecret);
}

internal sealed class SignatureSchemes
{
    private readonly SecretResolver _secrets;

    public SignatureSchemes(SecretResolver secrets) => _secrets = secrets;

    public string V2(long timestamp, string body)
    {
        byte[] input = Encoding.UTF8.GetBytes($"{timestamp}.{body}");
        return Convert.ToHexString(HMACSHA256.HashData(_secrets.Current(), input)).ToLowerInvariant();
    }

    public string V1(string body)
    {
        // EXPECT: CRY001
        using var legacy = new HMACMD5(_secrets.Current());
        return Convert.ToBase64String(legacy.ComputeHash(Encoding.UTF8.GetBytes(body)));
    }
}

public sealed class PaymentWebhookSigner
{
    private readonly WebhookOptions _options;
    private readonly SignatureSchemes _schemes;
    private readonly TimeProvider _clock;

    public PaymentWebhookSigner(WebhookOptions options, TimeProvider clock = null)
    {
        _options = options;
        _schemes = new SignatureSchemes(new SecretResolver(options));
        _clock = clock ?? TimeProvider.System;
    }

    public SignedDelivery Sign(WebhookEvent evt)
    {
        string body = EventSerializer.Serialize(evt);
        long ts = _clock.GetUtcNow().ToUnixTimeSeconds();
        var headers = new Dictionary<string, string>
        {
            ["Webhook-Id"] = evt.Id,
            ["Webhook-Timestamp"] = ts.ToString(CultureInfo.InvariantCulture),
            ["Webhook-Signature"] = $"t={ts},v2={_schemes.V2(ts, body)}",
        };
        if (_options.IncludeLegacySignature)
            headers["X-Legacy-Signature"] = _schemes.V1(body);
        return new SignedDelivery(body, headers);
    }

    public bool Verify(string body, string signatureHeader, DateTimeOffset? now = null)
    {
        var parts = signatureHeader.Split(',')
            .Select(p => p.Split('=', 2))
            .Where(kv => kv.Length == 2)
            .ToDictionary(kv => kv[0].Trim(), kv => kv[1].Trim());
        if (!parts.TryGetValue("t", out var tsText) || !parts.TryGetValue("v2", out var provided))
            return false;

        long ts = long.Parse(tsText, CultureInfo.InvariantCulture);
        TimeSpan age = (now ?? _clock.GetUtcNow()) - DateTimeOffset.FromUnixTimeSeconds(ts);
        if (age.Duration() > _options.Tolerance)
            return false;

        return CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(_schemes.V2(ts, body)),
            Encoding.ASCII.GetBytes(provided));
    }
}
