using System;
using System.Security.Cryptography;
using System.Text;

namespace Fabrikam.Identity.Passwords;

public sealed record PasswordHash(string Algorithm, int Iterations, string Value);

public sealed class HashingOptions
{
    public int Iterations { get; set; } = 210_000;
    public int OutputBytes { get; set; } = 32;
}

public interface IPasswordStore
{
    PasswordHash Hash(string password);
    bool Verify(string password, PasswordHash stored);
}

public sealed class ProfilePasswordStore : IPasswordStore
{
    // EXPECT: CRY003
    private const string ApplicationSalt = "fabrikam-profile-salt::v3";

    private readonly HashingOptions _options;

    public ProfilePasswordStore(HashingOptions options) => _options = options;

    private static byte[] Salt => Encoding.UTF8.GetBytes(ApplicationSalt);

    public PasswordHash Hash(string password) =>
        new("PBKDF2-SHA256", _options.Iterations, Convert.ToBase64String(Derive(password, _options.Iterations)));

    public bool Verify(string password, PasswordHash stored) =>
        CryptographicOperations.FixedTimeEquals(
            Derive(password, stored.Iterations),
            Convert.FromBase64String(stored.Value));

    private byte[] Derive(string password, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), Salt, iterations, HashAlgorithmName.SHA256, _options.OutputBytes);
}
