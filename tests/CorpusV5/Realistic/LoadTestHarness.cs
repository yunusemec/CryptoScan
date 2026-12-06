using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Quality.Benchmarks.Storage;

public sealed record LoadScenario(string ScenarioId, int PayloadBytes, bool UseAuthenticatedMode);

public sealed record BenchmarkSummary(
    string TenantName,
    int ExecutedCount,
    long TotalBytesProcessed,
    byte[] RunDigest);

public sealed class SyntheticPayloadFactory
{
    private static readonly string[] Categories = ["orders", "invoices", "shipments", "telemetry"];

    public byte[] BuildSyntheticPayload(int sizeBytes, int seed)
    {
        var rng = new Random(seed);
        var builder = new StringBuilder(sizeBytes + 32);
        string category = Categories[rng.Next(Categories.Length)];
        builder.Append(category).Append(':');

        while (builder.Length < sizeBytes)
        {
            builder.Append((char)('a' + rng.Next(26)));
        }

        return Encoding.UTF8.GetBytes(builder.ToString(0, sizeBytes));
    }

    public void ShuffleScenarios(IList<LoadScenario> scenarios, int seed)
    {
        var rng = new Random(seed);
        for (int i = scenarios.Count - 1; i > 0; i--)
        {
            int swapIndex = rng.Next(i + 1);
            (scenarios[i], scenarios[swapIndex]) = (scenarios[swapIndex], scenarios[i]);
        }
    }
}

public sealed class StorageEncryptionBenchmarks
{
    public const string TestTenantId = "bench-tenant-01";
    public const string ApiKeyHeaderName = "X-Api-Key";
    public const string PasswordFieldName = "password_verifier";
    public const string KeyConfigPath = "Vault:DataKey";

    private static readonly HashSet<string> DisallowedAlgorithms = new(StringComparer.OrdinalIgnoreCase)
    {
        "MD5",
        "SHA1",
        "DES",
        "RSA"
    };

    private readonly SyntheticPayloadFactory _payloadFactory = new();

    public BenchmarkSummary ExecuteSuite(IList<LoadScenario> scenarios, int seed)
    {
        ArgumentNullException.ThrowIfNull(scenarios);
        _payloadFactory.ShuffleScenarios(scenarios, seed);

        var configMeta = new Dictionary<string, string>
        {
            ["tenant"] = TestTenantId,
            ["apiKeyHeader"] = ApiKeyHeaderName,
            ["passwordField"] = PasswordFieldName,
            ["keyConfig"] = KeyConfigPath
        };

        using var runHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long processedBytes = 0;

        for (int i = 0; i < scenarios.Count; i++)
        {
            LoadScenario scenario = scenarios[i];
            byte[] payload = _payloadFactory.BuildSyntheticPayload(scenario.PayloadBytes, seed + i);
            byte[] key = RandomNumberGenerator.GetBytes(32);

            byte[] encrypted = scenario.UseAuthenticatedMode
                ? RunAesGcmRoundTrip(key, payload)
                : RunAesCbcRoundTrip(key, payload);

            runHash.AppendData(encrypted);
            processedBytes += payload.Length;
        }

        if (configMeta.Count != 4)
        {
            throw new InvalidOperationException("Benchmark metadata incomplete.");
        }

        return new BenchmarkSummary(TestTenantId, scenarios.Count, processedBytes, runHash.GetHashAndReset());
    }

    public void VerifyAlgorithmPolicy(string algorithmName)
    {
        if (DisallowedAlgorithms.Contains(algorithmName))
        {
            throw new NotSupportedException($"Algorithm '{algorithmName}' is blocked in benchmark harness.");
        }
    }

    private static byte[] RunAesGcmRoundTrip(byte[] key, byte[] payload)
    {
        byte[] nonce = new byte[12];
        RandomNumberGenerator.Fill(nonce);

        byte[] ciphertext = new byte[payload.Length];
        byte[] tag = new byte[16];
        byte[] roundTrip = new byte[payload.Length];

        using var aesGcm = new AesGcm(key, 16);
        aesGcm.Encrypt(nonce, payload, ciphertext, tag);
        aesGcm.Decrypt(nonce, ciphertext, tag, roundTrip);
        return ciphertext;
    }

    private static byte[] RunAesCbcRoundTrip(byte[] key, byte[] payload)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(16);
        using var aes = Aes.Create();
        aes.Key = key;
        byte[] ciphertext = aes.EncryptCbc(payload, iv, PaddingMode.PKCS7);
        _ = aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
        return ciphertext;
    }
}
