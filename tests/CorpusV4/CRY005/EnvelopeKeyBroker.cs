using System;
using System.Security.Cryptography;

namespace KeyBroker.Envelopes
{
    public sealed record BrokerOptions(
        string KeyPurpose,
        Func<AsymmetricAlgorithm> SignerFactory);

    public sealed class EnvelopeKeyBroker
    {
        private readonly BrokerOptions _options;

        public EnvelopeKeyBroker(BrokerOptions? options = null)
        {
            Func<AsymmetricAlgorithm> defaultFactory = ECDsa.Create;
            _options = options ?? new BrokerOptions("envelope-sign", defaultFactory);
        }

        public byte[] ExportWrappingPublicKey()
        {
            using var provider = CreateKeyProvider<RSA>();
            return provider.ExportSubjectPublicKeyInfo();
        }

        public byte[] ExportSigningPublicKey()
        {
            using var signer = _options.SignerFactory();
            return signer.ExportSubjectPublicKeyInfo();
        }

        private static TAlgorithm CreateKeyProvider<TAlgorithm>()
            where TAlgorithm : AsymmetricAlgorithm
        {
            var createMethod = typeof(TAlgorithm).GetMethod("Create", Type.EmptyTypes)!;
            return (TAlgorithm)createMethod.Invoke(null, null)!;
        }
    }
}
