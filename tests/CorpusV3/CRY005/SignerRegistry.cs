using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace CorpusV3.Cry005.SignerRegistryNs
{
    public sealed class SignerRegistry
    {
        private readonly Dictionary<string, Func<AsymmetricAlgorithm>> _factories =
            new(StringComparer.OrdinalIgnoreCase);

        public SignerRegistry Register(string scheme, Func<AsymmetricAlgorithm> factory)
        {
            _factories[scheme] = factory;
            return this;
        }

        public AsymmetricAlgorithm Create(string scheme) =>
            _factories.TryGetValue(scheme, out var f)
                ? f()
                : throw new KeyNotFoundException($"No signer registered for '{scheme}'.");

        public static SignerRegistry Default() => new SignerRegistry()
            // EXPECT: CRY005
            .Register("gov-legacy", DSA.Create)
            // EXPECT: CRY005
            .Register("standard", RSA.Create);
    }
}
