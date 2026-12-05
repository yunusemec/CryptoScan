// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry005.WebhookSignatureNs
{
    public interface IWebhookSecretStore
    {
        byte[] SecretFor(string subscriptionId);
    }

    /// <summary>
    /// Webhook signatures used to be RSA-based; they are now symmetric HMAC-SHA256,
    /// which does not depend on factoring/discrete-log hardness.
    /// </summary>
    public sealed class WebhookSignature
    {
        private readonly IWebhookSecretStore _secrets;

        public WebhookSignature(IWebhookSecretStore secrets) => _secrets = secrets;

        public string Compute(string subscriptionId, long timestamp, string body)
        {
            byte[] secret = _secrets.SecretFor(subscriptionId);
            byte[] data = Encoding.UTF8.GetBytes($"{timestamp}.{body}");
            return "v1=" + Convert.ToHexString(HMACSHA256.HashData(secret, data)).ToLowerInvariant();
        }

        public bool Verify(string subscriptionId, long timestamp, string body, string header)
        {
            byte[] expected = Encoding.ASCII.GetBytes(Compute(subscriptionId, timestamp, body));
            byte[] actual = Encoding.ASCII.GetBytes(header);
            return CryptographicOperations.FixedTimeEquals(expected, actual);
        }
    }
}
