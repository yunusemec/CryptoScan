using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace Proseware.Devices.Attestation;

public sealed record AttestationStatement(string Provider, byte[] Challenge, byte[] Signature, byte[] PublicKey);

public sealed class AttestationProviderRegistry
{
    private readonly Dictionary<string, Func<ECDsa>> _factories = new(StringComparer.Ordinal);

    public IReadOnlyList<string> Providers => _factories.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList();

    public AttestationProviderRegistry Register(string name, Func<ECDsa> factory)
    {
        _factories[name] = factory ?? throw new ArgumentNullException(nameof(factory));
        return this;
    }

    public static AttestationProviderRegistry CreateDefault() =>
        new AttestationProviderRegistry()
            // EXPECT: CRY005
            .Register("software", ECDsa.Create);

    public AttestationStatement Attest(string provider, byte[] challenge)
    {
        if (!_factories.TryGetValue(provider, out Func<ECDsa> factory))
            throw new KeyNotFoundException($"Attestation provider '{provider}' is not registered.");
        using ECDsa key = factory();
        byte[] signature = key.SignData(challenge, HashAlgorithmName.SHA256);
        return new AttestationStatement(provider, challenge, signature, key.ExportSubjectPublicKeyInfo());
    }
}
