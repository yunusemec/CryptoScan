using System.Text.Json.Nodes;
using CryptoScan.Core.Output;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Tests;

/// <summary>
/// CBOM belgesinin yapısı: zarf alanları, bileşenler, kanıt konumları,
/// araca özgü özellikler ve bağımlılık grafiği. Şemaya uygunluk ayrıca
/// <see cref="CbomSchemaTests"/>'te resmî şemayla sınanır.
/// </summary>
public class CbomWriterTests
{
    private const string FixedSerial = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";

    private static readonly DateTimeOffset FixedTimestamp =
        new(2026, 11, 23, 10, 30, 0, TimeSpan.FromHours(3));

    private static CbomOptions Fixed(string? componentName = "demo") => new()
    {
        SerialNumber = FixedSerial,
        Timestamp = FixedTimestamp,
        ComponentName = componentName,
    };

    private static JsonNode Document(string source, CbomOptions? options = null)
        => JsonNode.Parse(CbomJsonWriter.ToJson(
            TestInventory.Scan(("Vault.cs", source)),
            options ?? Fixed()))!;

    [Fact]
    public void Envelope_DeclaresCycloneDx16()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var document = Document(source);

        Assert.Equal(CbomJsonWriter.SchemaUrl, document["$schema"]!.GetValue<string>());
        Assert.Equal("CycloneDX", document["bomFormat"]!.GetValue<string>());
        Assert.Equal("1.6", document["specVersion"]!.GetValue<string>());
        Assert.Equal(FixedSerial, document["serialNumber"]!.GetValue<string>());
        Assert.Equal(1, document["version"]!.GetValue<int>());

        var metadata = document["metadata"]!;
        Assert.Equal(FixedTimestamp, metadata["timestamp"]!.GetValue<DateTimeOffset>());
        // Kaynak koddan üretiliyor: derlemeden önceki yaşam döngüsü evresi.
        Assert.Equal("pre-build", metadata["lifecycles"]![0]!["phase"]!.GetValue<string>());
        Assert.Equal("cryptoscan", metadata["tools"]!["components"]![0]!["name"]!.GetValue<string>());
        Assert.Equal("demo", metadata["component"]!["name"]!.GetValue<string>());
        Assert.Equal("application", metadata["component"]!["type"]!.GetValue<string>());
    }

    [Fact]
    public void FixedSerialAndTimestamp_MakeTheOutputReproducible()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA512.HashData(data);
            }
            """;

        var first = CbomJsonWriter.ToJson(TestInventory.Scan(("Vault.cs", source)), Fixed());
        var second = CbomJsonWriter.ToJson(TestInventory.Scan(("Vault.cs", source)), Fixed());

        Assert.Equal(first, second);
    }

    [Fact]
    public void WithoutOptions_ANewSerialNumberIsGenerated()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA512.HashData(data);
            }
            """;

        var result = TestInventory.Scan(("Vault.cs", source));

        var first = JsonNode.Parse(CbomJsonWriter.ToJson(result))!["serialNumber"]!.GetValue<string>();
        var second = JsonNode.Parse(CbomJsonWriter.ToJson(result))!["serialNumber"]!.GetValue<string>();

        Assert.StartsWith("urn:uuid:", first);
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void AlgorithmAsset_BecomesACryptographicAssetComponent()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Encrypt(byte[] data, byte[] key)
                {
                    var aes = Aes.Create();
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    aes.Key = key;
                    return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
                }
            }
            """;

        var component = Named(Components(Document(source)), "AES-256-CBC");

        Assert.Equal("cryptographic-asset", component["type"]!.GetValue<string>());
        Assert.Equal("crypto/algorithm/aes-256-cbc", component["bom-ref"]!.GetValue<string>());

        var crypto = component["cryptoProperties"]!;
        Assert.Equal("algorithm", crypto["assetType"]!.GetValue<string>());
        Assert.Equal("2.16.840.1.101.3.4.1.42", crypto["oid"]!.GetValue<string>());

        var algorithm = crypto["algorithmProperties"]!;
        Assert.Equal("block-cipher", algorithm["primitive"]!.GetValue<string>());
        Assert.Equal("cbc", algorithm["mode"]!.GetValue<string>());
        Assert.Equal("pkcs7", algorithm["padding"]!.GetValue<string>());
        Assert.Equal("256", algorithm["parameterSetIdentifier"]!.GetValue<string>());
        Assert.Equal(256, algorithm["classicalSecurityLevel"]!.GetValue<int>());
        Assert.Equal(5, algorithm["nistQuantumSecurityLevel"]!.GetValue<int>());
        Assert.Equal("software-plain-ram", algorithm["executionEnvironment"]!.GetValue<string>());
        Assert.Equal("generic", algorithm["implementationPlatform"]!.GetValue<string>());
        Assert.Contains("encrypt", algorithm["cryptoFunctions"]!.AsArray().Select(node => node!.GetValue<string>()));

        // Algoritma varlığında anahtar malzemesi özellikleri olmaz.
        Assert.Null(crypto["relatedCryptoMaterialProperties"]);
    }

    [Fact]
    public void QuantumStatus_IsCarriedAsAPropertyAndATag()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static AsymmetricAlgorithm Key() => RSA.Create(2048);

                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var components = Components(Document(source));

        var rsa = Named(components, "RSA-2048");
        Assert.Equal("quantum-vulnerable", Property(rsa, "quantumStatus"));
        Assert.Equal("kuantuma dayanıksız", Property(rsa, "quantumStatusLabel"));
        Assert.Equal("true", Property(rsa, "atRisk"));
        Assert.Equal("RSA", Property(rsa, "family"));
        Assert.Contains("quantum-vulnerable", Tags(rsa));
        Assert.Contains("at-risk", Tags(rsa));

        var sha = Named(components, "SHA-256");
        Assert.Equal("quantum-resistant", Property(sha, "quantumStatus"));
        Assert.Equal("false", Property(sha, "atRisk"));
        Assert.DoesNotContain("at-risk", Tags(sha));
    }

    [Fact]
    public void RelatedFindings_AreCarriedAsRepeatedProperties()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                private static readonly byte[] Key = { 1, 2, 3, 4, 5, 6, 7, 8 };

                public static byte[] Encrypt(byte[] data)
                {
                    var aes = Aes.Create();
                    aes.Mode = CipherMode.ECB;
                    aes.Key = Key;
                    return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
                }
            }
            """;

        var component = Named(Components(Document(source)), "AES-ECB");

        var findings = Properties(component, "finding");

        Assert.Equal(new[] { "CRY002", "CRY003" }, findings.OrderBy(value => value, StringComparer.Ordinal));
        Assert.Equal("critical", Property(component, "findingSeverity"));
        Assert.Equal("classically-weak", Property(component, "quantumStatus"));
    }

    [Fact]
    public void Occurrences_CarryLocationLineOffsetAndSymbol()
    {
        const string source = """
            using System.Security.Cryptography;

            public sealed class Vault
            {
                public byte[] Digest(byte[] data) => MD5.HashData(data);
            }
            """;

        var component = Named(Components(Document(source)), "MD5");

        var occurrence = component["evidence"]!["occurrences"]!.AsArray().Single();

        Assert.Equal("Vault.cs", occurrence!["location"]!.GetValue<string>());
        Assert.Equal(TestScan.LineOf(source, "MD5.HashData"), occurrence["line"]!.GetValue<int>());
        Assert.True(occurrence["offset"]!.GetValue<int>() > 0);
        Assert.Equal("Vault.Digest", occurrence["symbol"]!.GetValue<string>());
        Assert.Equal("algoritma burada seçiliyor", occurrence["additionalContext"]!.GetValue<string>());
    }

    [Fact]
    public void KeyMaterialAsset_UsesRelatedCryptoMaterialProperties()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                private static readonly byte[] FixedIv = { 9, 9, 9, 9, 9, 9, 9, 9 };

                public static void Configure(Aes aes) => aes.IV = FixedIv;
            }
            """;

        var component = Components(Document(source))
            .Single(node => node!["cryptoProperties"]!["assetType"]!.GetValue<string>()
                == "related-crypto-material")!;

        var crypto = component["cryptoProperties"]!;

        Assert.Equal(
            "initialization-vector",
            crypto["relatedCryptoMaterialProperties"]!["type"]!.GetValue<string>());
        Assert.Null(crypto["algorithmProperties"]);
        Assert.Equal("classically-weak", Property(component, "quantumStatus"));
        Assert.Contains("CRY003", Properties(component, "finding"));
    }

    [Fact]
    public void Dependencies_LinkTheApplicationToEveryAsset()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);

                public static AsymmetricAlgorithm Key() => RSA.Create(2048);
            }
            """;

        var document = Document(source);
        var componentRefs = Components(document)
            .Select(node => node!["bom-ref"]!.GetValue<string>())
            .ToArray();

        var dependencies = document["dependencies"]!.AsArray();
        var application = dependencies
            .Single(node => node!["ref"]!.GetValue<string>() == "application/demo")!;

        Assert.Equal(
            componentRefs.OrderBy(value => value, StringComparer.Ordinal),
            application["dependsOn"]!.AsArray()
                .Select(node => node!.GetValue<string>())
                .OrderBy(value => value, StringComparer.Ordinal));

        // Spesifikasyon, kendi bağımlılığı olmayan bileşenlerin de grafikte
        // boş öğe olarak bulunmasını ister.
        foreach (var reference in componentRefs)
        {
            Assert.Contains(dependencies, node => node!["ref"]!.GetValue<string>() == reference);
        }
    }

    [Fact]
    public void SummaryProperties_MatchTheInventory()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);

                public static byte[] LegacyDigest(byte[] data) => MD5.HashData(data);

                public static AsymmetricAlgorithm Key() => RSA.Create(2048);
            }
            """;

        var result = TestInventory.Scan(("Vault.cs", source));
        var metadata = JsonNode.Parse(CbomJsonWriter.ToJson(result, Fixed()))!["metadata"]!;

        Assert.Equal(result.Inventory.TotalCount.ToString(), MetadataProperty(metadata, "assets:total"));
        Assert.Equal(result.Inventory.AtRiskCount.ToString(), MetadataProperty(metadata, "assets:atRisk"));
        Assert.Equal(
            result.Inventory.QuantumVulnerableCount.ToString(),
            MetadataProperty(metadata, "assets:quantumVulnerable"));
        Assert.Equal(
            result.Inventory.ClassicallyWeakCount.ToString(),
            MetadataProperty(metadata, "assets:classicallyWeak"));
        Assert.Equal(
            result.Inventory.QuantumResistantCount.ToString(),
            MetadataProperty(metadata, "assets:quantumResistant"));
        Assert.Equal(result.Findings.Length.ToString(), MetadataProperty(metadata, "scan:findings"));
        Assert.Equal("1", MetadataProperty(metadata, "scan:files"));
        Assert.Equal("CRY001,CRY002,CRY003,CRY004,CRY005", MetadataProperty(metadata, "scan:rules"));
    }

    [Fact]
    public void EmptyInventory_ProducesADocumentWithoutComponents()
    {
        const string source = """
            public static class Plain
            {
                public static int Add(int left, int right) => left + right;
            }
            """;

        var document = JsonNode.Parse(CbomJsonWriter.ToJson(
            TestInventory.Scan(("Plain.cs", source)),
            Fixed()))!;

        Assert.Empty(document["components"]!.AsArray());
        Assert.Equal("0", MetadataProperty(document["metadata"]!, "assets:total"));

        // Uygulama bileşeni grafikte yine var, bağımlılığı yok.
        var application = document["dependencies"]!.AsArray().Single();
        Assert.Equal("application/demo", application!["ref"]!.GetValue<string>());
        Assert.Null(application["dependsOn"]);
    }

    [Fact]
    public void Write_CreatesTheFileWithATrailingNewline()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var directory = Path.Combine(Path.GetTempPath(), "cryptoscan-cbom-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(directory, "nested", "cbom.json");

        try
        {
            CbomJsonWriter.Write(TestInventory.Scan(("Vault.cs", source)), path, Fixed());

            var text = File.ReadAllText(path);

            Assert.EndsWith(Environment.NewLine, text);
            CycloneDxSchema.AssertValid(text);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }

    [Fact]
    public void ComponentName_DefaultsToTheScanRootFolderName()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var result = TestInventory.Scan(("Vault.cs", source)) with { Root = "/projects/PaymentGateway" };
        var document = JsonNode.Parse(CbomJsonWriter.ToJson(result, new CbomOptions
        {
            SerialNumber = FixedSerial,
            Timestamp = FixedTimestamp,
        }))!;

        Assert.Equal("PaymentGateway", document["metadata"]!["component"]!["name"]!.GetValue<string>());
    }

    private static JsonArray Components(JsonNode document) => document["components"]!.AsArray();

    /// <summary>Verilen adli bileseni dondurur.</summary>
    private static JsonNode Named(JsonArray components, string name)
        => components.Single(node => node!["name"]!.GetValue<string>() == name)!;

    private static IEnumerable<string> Tags(JsonNode component)
        => component["tags"]!.AsArray().Select(node => node!.GetValue<string>());

    private static string? Property(JsonNode component, string name)
        => Properties(component, name).SingleOrDefault();

    private static string[] Properties(JsonNode component, string name)
        => (component["properties"]?.AsArray() ?? new JsonArray())
            .Where(node => node!["name"]!.GetValue<string>() == CbomJsonWriter.PropertyPrefix + name)
            .Select(node => node!["value"]!.GetValue<string>())
            .ToArray();

    private static string? MetadataProperty(JsonNode metadata, string name)
        => Property(metadata, name);
}
