using System;
using System.Security.Cryptography;

namespace VaultRuntime.Configuration
{
    public sealed class VaultLookupOptions
    {
        public string MasterKeySetting { get; init; } = "Vault:MasterKeyPath";
        public string PasswordParamName { get; init; } = "@service_password";
        public string SaltQueryParameter { get; init; } = "Vault:SaltParam";
        public int Iterations { get; init; } = 150_000;
    }

    public static class SecretStoreClient
    {
        public static byte[] DeriveScopedKey(
            this Func<string, byte[]> secretResolver,
            VaultLookupOptions options,
            out byte[] salt)
        {
            byte[] masterMaterial = secretResolver(options.MasterKeySetting);
            salt = RandomNumberGenerator.GetBytes(16);
            return Rfc2898DeriveBytes.Pbkdf2(
                masterMaterial,
                salt,
                options.Iterations,
                HashAlgorithmName.SHA256,
                32);
        }
    }
}
