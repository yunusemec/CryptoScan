using System;
using System.Security.Cryptography;

namespace Contoso.Accounts.Credentials;

public sealed class CredentialDerivationCache
{
    private static readonly Lazy<byte[]> SharedSalt = new(() => Convert.FromBase64String("Y29ycC1wYmtkZjItc2FsdC0yMDI2"));

    public byte[] DeriveKey(ReadOnlySpan<byte> password, int iterations = 150_000)
    {
        return Rfc2898DeriveBytes.Pbkdf2(
            password,
            SharedSalt.Value,
            iterations,
            HashAlgorithmName.SHA256,
            32);
    }
}
