using System;
using System.Security.Cryptography;

namespace Northwind.Policy.Hashing;

public sealed class HashPolicyRegistry
{
    public HashAlgorithm Resolve(string algorithmName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(algorithmName);

        return algorithmName.Trim().ToUpperInvariant() switch
        {
            "MD5" or "SHA1" or "SHA-1" => throw new NotSupportedException(
                $"Algorithm '{algorithmName}' is not permitted by policy."),
            "SHA256" or "SHA-256" => SHA256.Create(),
            "SHA384" or "SHA-384" => SHA384.Create(),
            "SHA512" or "SHA-512" => SHA512.Create(),
            _ => throw new ArgumentException($"Unknown algorithm '{algorithmName}'.", nameof(algorithmName))
        };
    }

    public byte[] ComputeCheckedHash(string algorithmName, byte[] payload)
    {
        using HashAlgorithm algorithm = Resolve(algorithmName);
        return algorithm.ComputeHash(payload);
    }
}
