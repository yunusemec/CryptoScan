using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace StreamAudit.Integrity
{
    public interface ISignatureEnvelope
    {
        Task<byte[]> SignPayloadAsync(Stream payload, byte[] key, CancellationToken cancellationToken = default);
        Task<bool> VerifyPayloadAsync(Stream payload, byte[] key, byte[] expectedTag, CancellationToken cancellationToken = default);
    }

    public sealed class DigestStreamProcessor : ISignatureEnvelope
    {
        public async Task<byte[]> SignPayloadAsync(
            Stream payload,
            byte[] key,
            CancellationToken cancellationToken = default)
        {
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA384, key);
            byte[] buffer = new byte[4096];
            int read;
            while ((read = await payload.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                hmac.AppendData(buffer, 0, read);
            }

            return hmac.GetCurrentHash();
        }

        public async Task<bool> VerifyPayloadAsync(
            Stream payload,
            byte[] key,
            byte[] expectedTag,
            CancellationToken cancellationToken = default)
        {
            byte[] actual = await SignPayloadAsync(payload, key, cancellationToken).ConfigureAwait(false);
            return CryptographicOperations.FixedTimeEquals(actual, expectedTag);
        }
    }
}
