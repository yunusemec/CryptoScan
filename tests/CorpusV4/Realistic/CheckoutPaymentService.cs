using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace CommerceCore.Checkout
{
    public sealed record PaymentRequest(
        string OrderId,
        string Currency,
        decimal Amount,
        string CustomerEmail,
        string PaymentInstrumentRef);

    public sealed record PaymentReceipt(
        string OrderId,
        string WebhookSignature,
        byte[] SealedInstrumentMetadata,
        TimeSpan NextCallbackRetry);

    public interface IPaymentKeyStore
    {
        byte[] ResolveKey(string settingKeyName);
    }

    public sealed class CheckoutHeaderPolicy
    {
        public const string ApiKeyHeader = "X-Checkout-Api-Key";
        public const string PasswordField = "merchant_password_ref";
        public const string SecretVaultPath = "Payments:WebhookSigningSecret";
        public const string EnvelopeKeyPath = "Payments:MetadataEncryptionKey";
        public const string TokenCookieName = "__Host-checkout-ctx";
    }

    public sealed class CheckoutPaymentService
    {
        private readonly IPaymentKeyStore _keyStore;

        public CheckoutPaymentService(IPaymentKeyStore keyStore)
        {
            _keyStore = keyStore ?? throw new ArgumentNullException(nameof(keyStore));
        }

        public Task<PaymentReceipt> ProcessPaymentAsync(
            PaymentRequest request,
            IReadOnlyDictionary<string, string> headers,
            int attemptIndex = 0)
        {
            if (request.Amount <= 0m)
            {
                throw new ArgumentOutOfRangeException(nameof(request), "Payment amount must be positive.");
            }

            _ = headers.TryGetValue(CheckoutHeaderPolicy.ApiKeyHeader, out string? callerTag);
            byte[] webhookKey = _keyStore.ResolveKey(CheckoutHeaderPolicy.SecretVaultPath);
            byte[] envelopeKey = _keyStore.ResolveKey(CheckoutHeaderPolicy.EnvelopeKeyPath);

            string canonical = $"{request.OrderId}|{request.Currency}|{request.Amount:F2}|{callerTag ?? "web"}";
            string signature = ComputeWebhookMac(canonical, webhookKey);
            byte[] sealedMeta = SealInstrumentMetadata(request, envelopeKey);
            TimeSpan retryDelay = ComputeCallbackRetryDelay(attemptIndex);

            return Task.FromResult(new PaymentReceipt(
                request.OrderId,
                signature,
                sealedMeta,
                retryDelay));
        }

        public bool VerifyWebhookSignature(string canonicalPayload, string providedHexSignature)
        {
            byte[] webhookKey = _keyStore.ResolveKey(CheckoutHeaderPolicy.SecretVaultPath);
            byte[] expected = HMACSHA256.HashData(webhookKey, Encoding.UTF8.GetBytes(canonicalPayload));
            byte[] actual;
            try
            {
                actual = Convert.FromHexString(providedHexSignature);
            }
            catch (FormatException)
            {
                return false;
            }

            return actual.Length == expected.Length &&
                   CryptographicOperations.FixedTimeEquals(expected, actual);
        }

        private static string ComputeWebhookMac(string canonical, byte[] key)
        {
            byte[] mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(canonical));
            return Convert.ToHexString(mac).ToLowerInvariant();
        }

        private static byte[] SealInstrumentMetadata(PaymentRequest request, byte[] key)
        {
            byte[] plaintext = Encoding.UTF8.GetBytes($"{request.CustomerEmail}|{request.PaymentInstrumentRef}");
            Span<byte> nonce = stackalloc byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] cipher = new byte[plaintext.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
            byte[] aad = Encoding.UTF8.GetBytes(request.OrderId);

            using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, plaintext, cipher, tag, aad);

            byte[] result = new byte[nonce.Length + tag.Length + cipher.Length];
            nonce.CopyTo(result);
            tag.CopyTo(result.AsSpan(nonce.Length));
            cipher.CopyTo(result.AsSpan(nonce.Length + tag.Length));
            return result;
        }

        private static TimeSpan ComputeCallbackRetryDelay(int attempt)
        {
            int bounded = Math.Clamp(attempt, 0, 5);
            double baseMs = 200.0 * Math.Pow(2, bounded);
            double factor = 0.6 + 0.8 * Random.Shared.NextDouble();
            return TimeSpan.FromMilliseconds(baseMs * factor);
        }
    }
}
