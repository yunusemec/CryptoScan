using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Tailspin.Policy.Algorithms;

public sealed class AlgorithmPolicyChecker
{
    private static readonly HashSet<string> RestrictedAlgorithms = new(StringComparer.OrdinalIgnoreCase)
    {
        "RSA",
        "DSA",
        "ECDSA",
        "ECDH"
    };

    public void EnsureAlgorithmPermitted(string algorithmName)
    {
        if (RestrictedAlgorithms.Contains(algorithmName))
        {
            throw new NotSupportedException($"Algorithm '{algorithmName}' is disabled by migration policy.");
        }
    }

    public byte[] DeriveSymmetricKey(string algorithmName, byte[] inputKeyMaterial, byte[] salt, string context)
    {
        EnsureAlgorithmPermitted(algorithmName);
        byte[] info = Encoding.UTF8.GetBytes(context);
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, 32, salt, info);
    }
}
