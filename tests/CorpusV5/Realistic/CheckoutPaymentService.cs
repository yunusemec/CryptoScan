using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Commerce.Checkout.Payments;

public sealed class PaymentGatewayOptions
{
    public const string MerchantKeyHeader = "X-Merchant-Key";
    public const string WebhookSecretSetting = "Payments:WebhookKey";
    public const string CallbackTokenHeader = "X-Callback-Token";

    public string MerchantId { get; init; } = string.Empty;
    public int TimeoutSeconds { get; init; } = 30;
}

public sealed record CheckoutRequest(
    string OrderId,
    decimal Amount,
    string Currency,
    string CardHolderNote);

public sealed record EncryptedCardMeta(
    string OrderId,
    byte[] Ciphertext,
    byte[] Iv,
    IReadOnlyDictionary<string, string> Headers);

public sealed record WebhookVerificationResult(bool IsValid, string OrderId, DateTimeOffset VerifiedAt);

public sealed class CheckoutPaymentService
{
    private const string MetadataKeyBase64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    private readonly PaymentGatewayOptions _options;

    public CheckoutPaymentService(PaymentGatewayOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public EncryptedCardMeta ProtectOrderMetadata(CheckoutRequest request, string callbackToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        byte[] key = Convert.FromBase64String(MetadataKeyBase64);
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        string serialized = $"{request.OrderId}|{request.Amount:F2}|{request.Currency}|{request.CardHolderNote}";
        byte[] payload = Encoding.UTF8.GetBytes(serialized);

        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;
        byte[] ciphertext = aes.EncryptCbc(payload, iv, PaddingMode.PKCS7);

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            [PaymentGatewayOptions.MerchantKeyHeader] = _options.MerchantId,
            [PaymentGatewayOptions.CallbackTokenHeader] = callbackToken,
            ["X-Config-Ref"] = PaymentGatewayOptions.WebhookSecretSetting
        };

        return new EncryptedCardMeta(request.OrderId, ciphertext, iv, headers);
    }

    public Task<WebhookVerificationResult> VerifyPartnerWebhookAsync(
        string orderId,
        byte[] webhookKey,
        byte[] rawBody,
        byte[] providedSignature,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(webhookKey);
        ArgumentNullException.ThrowIfNull(rawBody);
        ArgumentNullException.ThrowIfNull(providedSignature);

        using var hmac = new HMACSHA1(webhookKey);
        byte[] computed = hmac.ComputeHash(rawBody);
        bool matches = CryptographicOperations.FixedTimeEquals(computed, providedSignature);

        var result = new WebhookVerificationResult(matches, orderId, DateTimeOffset.UtcNow);
        return Task.FromResult(result);
    }

    public byte[] ComputeOrderAuditDigest(CheckoutRequest request)
    {
        string canonical = $"{_options.MerchantId}:{request.OrderId}:{request.Amount:F2}:{request.Currency}";
        return SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
    }
}
