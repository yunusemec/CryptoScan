// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace CorpusV3.Cry003.SecretsBootstrapNs
{
    public interface ISecretSource
    {
        string? Get(string name);
    }

    public sealed class EnvironmentSecretSource : ISecretSource
    {
        public string? Get(string name) => Environment.GetEnvironmentVariable(name);
    }

    public sealed class SecretsBootstrap
    {
        // Names of configuration entries, not secrets themselves.
        public const string EncryptionKeyName = "APP_ENCRYPTION_KEY";
        public const string SigningKeyName = "APP_SIGNING_KEY";

        private static readonly IReadOnlyList<string> Required = new[] { EncryptionKeyName, SigningKeyName };

        private readonly ISecretSource _source;

        public SecretsBootstrap(ISecretSource source) => _source = source;

        public byte[] EncryptionKey => Load(EncryptionKeyName);

        public byte[] SigningKey => Load(SigningKeyName);

        public IEnumerable<string> Missing()
        {
            foreach (string name in Required)
                if (string.IsNullOrWhiteSpace(_source.Get(name)))
                    yield return name;
        }

        private byte[] Load(string name)
        {
            string value = _source.Get(name) ?? throw new InvalidOperationException($"{name} is not set.");
            byte[] key = Convert.FromBase64String(value);
            if (key.Length != 32)
            {
                CryptographicOperations.ZeroMemory(key);
                throw new InvalidOperationException($"{name} must be 256 bits.");
            }
            return key;
        }
    }
}
