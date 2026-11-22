using System;
using System.Security.Cryptography;

namespace AdventureWorks.Payments.Envelopes;

public sealed class EnvelopeOpener : IDisposable
{
    private readonly RSA _rsa;
    private readonly RSAEncryptionPadding _padding;

    private EnvelopeOpener(RSA rsa, RSAEncryptionPadding padding) => (_rsa, _padding) = (rsa, padding);

    public byte[] Open(byte[] wrappedKey, byte[] iv, byte[] body)
    {
        byte[] contentKey = _rsa.Decrypt(wrappedKey, _padding);
        try
        {
            using Aes aes = Aes.Create();
            aes.Key = contentKey;
            return aes.DecryptCbc(body, iv);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(contentKey);
        }
    }

    public void Dispose() => _rsa.Dispose();

    public sealed class Builder
    {
        private string _privateKeyPem;
        private bool _oaep = true;

        public Builder WithPrivateKeyPem(string pem)
        {
            _privateKeyPem = pem;
            return this;
        }

        public Builder WithOaep(bool enabled)
        {
            _oaep = enabled;
            return this;
        }

        public EnvelopeOpener Build()
        {
            return new EnvelopeOpener(LoadKey(), _oaep ? RSAEncryptionPadding.OaepSHA256 : RSAEncryptionPadding.Pkcs1);

            RSA LoadKey()
            {
                // EXPECT: CRY005
                var provider = new RSACryptoServiceProvider(2048);
                if (!string.IsNullOrEmpty(_privateKeyPem))
                    provider.ImportFromPem(_privateKeyPem);
                return provider;
            }
        }
    }
}
