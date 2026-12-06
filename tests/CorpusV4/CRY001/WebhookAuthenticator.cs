using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace RelayHub.Webhooks
{
    public sealed record WebhookAuthOptions(
        int Iterations,
        int DerivedLength,
        HashAlgorithmName DerivationHash);

    public sealed class WebhookAuthenticator
    {
        private readonly WebhookAuthOptions _options;

        public WebhookAuthenticator(WebhookAuthOptions? options = null)
        {
            _options = options ?? new WebhookAuthOptions(
                Iterations: 120_000,
                DerivedLength: 32,
                DerivationHash: HashAlgorithmName.SHA1);
        }

        public byte[] DeriveSigningMaterial(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> salt)
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                secret,
                salt,
                _options.Iterations,
                _options.DerivationHash,
                _options.DerivedLength);
        }

        public async Task<byte[]> ComputeStreamMacAsync(
            Stream body,
            byte[] signingKey,
            CancellationToken cancellationToken = default)
        {
            using var mac = new HMACMD5(signingKey);
            return await mac.ComputeHashAsync(body, cancellationToken).ConfigureAwait(false);
        }
    }
}
