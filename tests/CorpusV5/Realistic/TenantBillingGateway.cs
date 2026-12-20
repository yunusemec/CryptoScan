using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Billing.Tenants.Gateway;

public interface ITenantKeyVault
{
    Task<byte[]> GetWrappingKeyAsync(string settingName, CancellationToken cancellationToken);
    Task<byte[]> GetWebhookKeyAsync(string settingName, CancellationToken cancellationToken);
}

public sealed class BillingGatewayOptions
{
    public const string EncryptionKeySetting = "Billing:EncryptionKey";
    public const string WebhookSecretHeader = "X-Webhook-Secret";
    public const string RefreshTokenCookie = "billing_rt";
    public const string DbPasswordEnvVar = "BILLING_DB_PASSWORD";

    public CipherMode FallbackMode { get; init; } = CipherMode.CBC;
    public string WebhookKeySetting { get; init; } = "Billing:WebhookSigningKey";
}

public sealed record InvoiceDocument(
    string InvoiceNumber,
    string TenantId,
    decimal TotalAmount,
    string Currency,
    DateOnly IssuedDate);

public sealed record EncryptedInvoiceEnvelope(
    string InvoiceNumber,
    byte[] Nonce,
    byte[] Ciphertext,
    byte[] Tag,
    byte[] WrappedDataKey,
    byte[] WrappingIv,
    byte[] Signature,
    IReadOnlyDictionary<string, string> Metadata);

public sealed class TenantBillingGateway
{
    private readonly ITenantKeyVault _keyVault;
    private readonly BillingGatewayOptions _options;

    public TenantBillingGateway(ITenantKeyVault keyVault, BillingGatewayOptions options)
    {
        _keyVault = keyVault ?? throw new ArgumentNullException(nameof(keyVault));
        _options = options ?? throw new ArgumentNullException(nameof(options));

        if (_options.FallbackMode == CipherMode.ECB)
        {
            throw new NotSupportedException("Block mode is not allowed for tenant invoice encryption.");
        }
    }

    public async Task<EncryptedInvoiceEnvelope> SealInvoiceAsync(
        InvoiceDocument invoice,
        string correlationId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(invoice);

        byte[] wrappingKey = await _keyVault
            .GetWrappingKeyAsync(BillingGatewayOptions.EncryptionKeySetting, cancellationToken)
            .ConfigureAwait(false);
        byte[] webhookKey = await _keyVault
            .GetWebhookKeyAsync(_options.WebhookKeySetting, cancellationToken)
            .ConfigureAwait(false);

        byte[] payload = FormatInvoice(invoice);
        byte[] aad = Encoding.UTF8.GetBytes($"{invoice.TenantId}:{invoice.InvoiceNumber}");
        (byte[] dek, byte[] nonceBytes, byte[] ciphertext, byte[] tag) = SealPayload(payload, aad);

        byte[] wrappingIv = new byte[16];
        RandomNumberGenerator.Fill(wrappingIv);

        using var aes = Aes.Create();
        aes.Key = wrappingKey;
        aes.Mode = _options.FallbackMode;
        aes.Padding = PaddingMode.PKCS7;
        byte[] wrappedDek = aes.EncryptCbc(dek, wrappingIv, PaddingMode.PKCS7);

        byte[] signature = HMACSHA256.HashData(webhookKey, ciphertext);
        var metadata = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Correlation-Id"] = correlationId,
            ["X-Secret-Header-Name"] = BillingGatewayOptions.WebhookSecretHeader,
            ["X-Cookie-Name"] = BillingGatewayOptions.RefreshTokenCookie,
            ["X-Db-Env-Ref"] = BillingGatewayOptions.DbPasswordEnvVar
        };

        return new EncryptedInvoiceEnvelope(
            invoice.InvoiceNumber,
            nonceBytes,
            ciphertext,
            tag,
            wrappedDek,
            wrappingIv,
            signature,
            metadata);
    }

    private static (byte[] Dek, byte[] Nonce, byte[] Ciphertext, byte[] Tag) SealPayload(
        ReadOnlySpan<byte> payload,
        ReadOnlySpan<byte> aad)
    {
        byte[] dek = new byte[32];
        RandomNumberGenerator.Fill(dek);

        Span<byte> nonce = stackalloc byte[12];
        RandomNumberGenerator.Fill(nonce);

        byte[] ciphertext = new byte[payload.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(dek, 16);
        aesGcm.Encrypt(nonce, payload, ciphertext, tag, aad);
        return (dek, nonce.ToArray(), ciphertext, tag);
    }

    private static byte[] FormatInvoice(InvoiceDocument invoice)
    {
        string text = string.Create(
            CultureInfo.InvariantCulture,
            $"{invoice.InvoiceNumber}|{invoice.TenantId}|{invoice.TotalAmount:F2}|{invoice.Currency}|{invoice.IssuedDate:yyyy-MM-dd}");
        return Encoding.UTF8.GetBytes(text);
    }
}
