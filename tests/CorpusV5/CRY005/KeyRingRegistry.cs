using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Tailspin.Keys.Registry;

public static class AsymmetricExportExtensions
{
    public static byte[] ExportPublicDer(this AsymmetricAlgorithm algorithm)
    {
        return algorithm.ExportSubjectPublicKeyInfo();
    }
}

public sealed class KeyRingRegistry
{
    private readonly Dictionary<string, Type> _registeredTypes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Func<AsymmetricAlgorithm>> _factories = new(StringComparer.OrdinalIgnoreCase);

    public void RegisterSigner<TAlgorithm>(string slotName)
        where TAlgorithm : AsymmetricAlgorithm
    {
        _registeredTypes[slotName] = typeof(TAlgorithm);
    }

    public void RegisterFactory(string slotName, Func<AsymmetricAlgorithm> factory)
    {
        _factories[slotName] = factory;
    }

    public byte[] BuildDefaultPublicKey(string slotName)
    {
        using AsymmetricAlgorithm alg = _factories[slotName]();
        return alg.ExportPublicDer();
    }

    public void ConfigureDefaults()
    {
        RegisterSigner<ECDsa>("document-signing");
        RegisterFactory("license-signing", RSA.Create);
    }
}
