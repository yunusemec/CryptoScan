using System;
using System.Security.Cryptography;

namespace Northwind.Identity.Derivation;

public enum HashTier
{
    Compact,
    Standard,
    Extended
}

public sealed class PasswordHasherProfile
{
    public byte[] DeriveVerifier(
        ReadOnlySpan<byte> password,
        ReadOnlySpan<byte> salt,
        int iterations,
        HashTier tier)
    {
        HashAlgorithmName algorithm = tier switch
        {
            HashTier.Compact => HashAlgorithmName.SHA1,
            HashTier.Standard => HashAlgorithmName.SHA256,
            HashTier.Extended => HashAlgorithmName.SHA512,
            _ => throw new ArgumentOutOfRangeException(nameof(tier))
        };

        return Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, algorithm, 32);
    }
}
