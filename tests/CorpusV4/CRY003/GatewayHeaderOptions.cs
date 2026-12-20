using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace EdgePortal.Gateway
{
    public interface ISecretStore
    {
        byte[] LoadSecretBytes(string settingPath);
    }

    public sealed class GatewayHeaderOptions
    {
        public const string ApiKeyHeader = "X-Gateway-Api-Key";
        public const string PasswordField = "password_hash";
        public const string SigningSecretSetting = "Gateway:HmacSecretName";
        public const string AccessTokenCookie = "__Host-gateway-token";

        private readonly ISecretStore _secrets;

        public GatewayHeaderOptions(ISecretStore secrets)
        {
            _secrets = secrets ?? throw new ArgumentNullException(nameof(secrets));
        }

        public string ComputeRequestMac(IReadOnlyDictionary<string, string> headers, string payload)
        {
            headers.TryGetValue(ApiKeyHeader, out string? callerId);
            byte[] signingKey = _secrets.LoadSecretBytes(SigningSecretSetting);
            byte[] data = Encoding.UTF8.GetBytes($"{callerId ?? string.Empty}|{payload}");
            return Convert.ToHexString(HMACSHA256.HashData(signingKey, data));
        }

        public byte[] SealCookieValue(ReadOnlySpan<byte> tokenBytes, string keyConfigName)
        {
            byte[] key = _secrets.LoadSecretBytes(keyConfigName);
            Span<byte> nonce = stackalloc byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] cipher = new byte[tokenBytes.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
            using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, tokenBytes, cipher, tag);

            byte[] envelope = new byte[nonce.Length + tag.Length + cipher.Length];
            nonce.CopyTo(envelope);
            tag.CopyTo(envelope.AsSpan(nonce.Length));
            cipher.CopyTo(envelope.AsSpan(nonce.Length + tag.Length));
            return envelope;
        }
    }
}
