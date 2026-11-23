using System.Collections.Immutable;
using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Tests;

/// <summary>
/// Envanter geçişinin testleri: hangi varlıklar toplanıyor, parametreleri
/// koddan nasıl okunuyor, kuantum durumu nasıl sınıflandırılıyor ve kural
/// bulguları varlıklara nasıl bağlanıyor.
///
/// Örnekler tamamen bu dosyada yazılıdır; corpus kullanılmaz.
/// </summary>
public class InventoryTests
{
    // ---- Simetrik şifreleme ----

    [Fact]
    public void Aes_WithModeKeySizeAndPadding_IsNamedWithItsParameters()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static ICryptoTransform Create()
                {
                    var aes = Aes.Create();
                    aes.KeySize = 256;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                    return aes.CreateEncryptor();
                }
            }
            """;

        var asset = TestInventory.Asset("AES-256-CBC", source);

        Assert.Equal(CryptoAssetType.Algorithm, asset.AssetType);
        Assert.Equal("AES", asset.Family);
        Assert.Equal(CryptoPrimitive.BlockCipher, asset.Primitive);
        Assert.Equal(QuantumStatus.QuantumResistant, asset.QuantumStatus);
        Assert.Equal(256, asset.KeySizeBits);
        Assert.Equal(CryptoMode.Cbc, asset.Mode);
        Assert.Equal("CBC", asset.ModeName);
        Assert.Equal(CryptoPadding.Pkcs7, asset.Padding);
        Assert.Equal("PKCS7", asset.PaddingName);
        Assert.Equal("256", asset.ParameterSetIdentifier);
        Assert.Equal(256, asset.ClassicalSecurityLevel);
        Assert.Equal(5, asset.NistQuantumSecurityLevel);
        // aes256-CBC (NIST): 2.16.840.1.101.3.4.1.42
        Assert.Equal("2.16.840.1.101.3.4.1.42", asset.Oid);
        Assert.Contains(CryptoFunction.Encrypt, asset.Functions);
        Assert.False(asset.AtRisk);
        Assert.Empty(asset.RelatedRuleIds);
    }

    [Fact]
    public void AesEcb_IsClassicallyWeak_AndCarriesTheEcbFinding()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Encrypt(byte[] data, byte[] key)
                {
                    var aes = Aes.Create();
                    aes.Mode = CipherMode.ECB;
                    aes.Key = key;
                    return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
                }
            }
            """;

        var asset = TestInventory.Asset("AES-ECB", source);

        Assert.Equal(CryptoMode.Ecb, asset.Mode);
        // Algoritma sağlam, yapılandırma değil: ECB bugünün bilgisayarlarıyla zayıf.
        Assert.Equal(QuantumStatus.ClassicallyWeak, asset.QuantumStatus);
        Assert.True(asset.AtRisk);
        Assert.Equal(new[] { "CRY002" }, asset.RelatedRuleIds);
        Assert.Equal(Severity.High, asset.MaxFindingSeverity);
    }

    [Fact]
    public void ModeGivenThroughAConstant_IsResolvedToItsDeclaration()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                private const CipherMode Legacy = CipherMode.ECB;

                public static void Configure(Aes aes)
                {
                    aes.Mode = Legacy;
                }
            }
            """;

        var asset = TestInventory.Asset("AES-ECB", source);

        Assert.Equal(CryptoMode.Ecb, asset.Mode);

        // Modun gerçekten yazıldığı satır da kanıta giriyor; CRY002 orada bildirdiği
        // için bulgu varlığa bağlanabiliyor.
        var declarationLine = TestScan.LineOf(source, "private const CipherMode Legacy");
        Assert.Contains(asset.Occurrences, occurrence => occurrence.Line == declarationLine);
        Assert.Equal(new[] { "CRY002" }, asset.RelatedRuleIds);
    }

    [Fact]
    public void ObjectInitializer_ParametersAreRead()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static SymmetricAlgorithm Build() => new AesManaged
                {
                    KeySize = 128,
                    Mode = CipherMode.CFB,
                    Padding = PaddingMode.None,
                };
            }
            """;

        var asset = TestInventory.Asset("AES-128-CFB", source);

        Assert.Equal(128, asset.KeySizeBits);
        Assert.Equal(CryptoMode.Cfb, asset.Mode);
        Assert.Equal(CryptoPadding.Raw, asset.Padding);
        Assert.Equal("None", asset.PaddingName);
        Assert.Equal(1, asset.NistQuantumSecurityLevel);
    }

    [Fact]
    public void OneShotEcbCallOnAChainedFactory_IsTracked()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Encrypt(byte[] data, byte[] key)
                    => Aes.Create().EncryptEcb(data, PaddingMode.None);
            }
            """;

        var asset = TestInventory.Asset("AES-ECB", source);

        Assert.Equal(CryptoMode.Ecb, asset.Mode);
        Assert.Equal(QuantumStatus.ClassicallyWeak, asset.QuantumStatus);
        Assert.Contains(CryptoFunction.Encrypt, asset.Functions);
    }

    [Fact]
    public void AesGcm_IsAuthenticatedEncryptionWithoutPadding()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static void Encrypt(byte[] key, byte[] nonce, byte[] data, byte[] tag)
                {
                    using var gcm = new AesGcm(key, 16);
                    gcm.Encrypt(nonce, data, data, tag);
                }
            }
            """;

        var asset = TestInventory.Asset("AES-GCM", source);

        Assert.Equal(CryptoPrimitive.Ae, asset.Primitive);
        Assert.Equal(CryptoMode.Gcm, asset.Mode);
        Assert.Equal(CryptoPadding.Raw, asset.Padding);
        Assert.Equal(QuantumStatus.QuantumResistant, asset.QuantumStatus);
        Assert.Contains(CryptoFunction.Encrypt, asset.Functions);
        Assert.False(asset.AtRisk);
    }

    [Theory]
    [InlineData("DES", "DES")]
    [InlineData("TripleDES", "TripleDES")]
    [InlineData("RC2", "RC2")]
    public void RetiredBlockCiphers_AreClassicallyWeak(string typeName, string expectedName)
    {
        var source = $$"""
            using System.Security.Cryptography;

            public static class Sample
            {
                public static SymmetricAlgorithm Build() => {{typeName}}.Create();
            }
            """;

        var asset = TestInventory.Asset(expectedName, source);

        Assert.Equal(QuantumStatus.ClassicallyWeak, asset.QuantumStatus);
        Assert.True(asset.AtRisk);
        Assert.Contains("CRY001", asset.RelatedRuleIds);
    }

    // ---- Özet ve MAC ----

    [Fact]
    public void Sha256OneShot_IsAQuantumResistantHash()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var asset = TestInventory.Asset("SHA-256", source);

        Assert.Equal(CryptoPrimitive.Hash, asset.Primitive);
        Assert.Equal(QuantumStatus.QuantumResistant, asset.QuantumStatus);
        Assert.Equal(new[] { CryptoFunction.Digest }, asset.Functions);
        Assert.Equal(128, asset.ClassicalSecurityLevel);
        Assert.Equal(2, asset.NistQuantumSecurityLevel);
        Assert.Equal("2.16.840.1.101.3.4.2.1", asset.Oid);
        Assert.False(asset.AtRisk);
    }

    [Fact]
    public void Md5_IsClassicallyWeak_AndCarriesTheBrokenAlgorithmFinding()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Digest(byte[] data)
                {
                    using var md5 = MD5.Create();
                    return md5.ComputeHash(data);
                }
            }
            """;

        var asset = TestInventory.Asset("MD5", source);

        Assert.Equal(QuantumStatus.ClassicallyWeak, asset.QuantumStatus);
        Assert.Equal(0, asset.ClassicalSecurityLevel);
        Assert.Equal(new[] { "CRY001" }, asset.RelatedRuleIds);
        Assert.Contains(CryptoFunction.Digest, asset.Functions);

        // Hem fabrika hem kullanım satırı kanıta giriyor.
        Assert.Equal(2, asset.Occurrences.Length);
        Assert.Contains(asset.Occurrences, occurrence => occurrence.Kind == OccurrenceKind.Introduction);
        Assert.Contains(asset.Occurrences, occurrence => occurrence.Kind == OccurrenceKind.Use);
    }

    [Fact]
    public void HmacSha256_IsAMacAndItsHashCallProducesATag()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Sign(byte[] key, byte[] data)
                {
                    using var mac = new HMACSHA256(key);
                    return mac.ComputeHash(data);
                }
            }
            """;

        var asset = TestInventory.Asset("HMAC-SHA256", source);

        Assert.Equal(CryptoPrimitive.Mac, asset.Primitive);
        Assert.Equal(QuantumStatus.QuantumResistant, asset.QuantumStatus);
        // MAC'te özet çağrısı etiket üretir.
        Assert.Equal(new[] { CryptoFunction.Tag }, asset.Functions);
        Assert.Equal("1.2.840.113549.2.9", asset.Oid);
    }

    [Fact]
    public void HmacSha1_IsClassicallyWeakButKeepsItsSecurityLevel()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Sign(byte[] key, byte[] data) => new HMACSHA1(key).ComputeHash(data);
            }
            """;

        var asset = TestInventory.Asset("HMAC-SHA1", source);

        Assert.Equal(QuantumStatus.ClassicallyWeak, asset.QuantumStatus);
        Assert.Equal(160, asset.ClassicalSecurityLevel);
    }

    // ---- Anahtar türetme ve rastgelelik ----

    [Fact]
    public void Pbkdf2_RecordsIterations_AndItsHashIsItsOwnAsset()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Derive(string password, byte[] salt)
                {
                    using var kdf = new Rfc2898DeriveBytes(password, salt, 310000, HashAlgorithmName.SHA256);
                    return kdf.GetBytes(32);
                }
            }
            """;

        var inventory = TestInventory.Of(source);
        var kdf = TestInventory.Asset(inventory, "PBKDF2");

        Assert.Equal(CryptoPrimitive.Kdf, kdf.Primitive);
        Assert.Equal(310000, kdf.Iterations);
        Assert.Equal(QuantumStatus.QuantumResistant, kdf.QuantumStatus);
        Assert.Equal(new[] { CryptoFunction.Keyderive }, kdf.Functions);
        Assert.Equal("1.2.840.113549.1.5.12", kdf.Oid);

        // Özet ilkeli ayrı bir varlıktır: envanter "PBKDF2-SHA256" uydurmaz.
        var hash = TestInventory.Asset(inventory, "SHA-256");
        Assert.Equal(CryptoPrimitive.Hash, hash.Primitive);
    }

    [Fact]
    public void RandomNumberGenerator_IsAQuantumResistantGenerator()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Key()
                {
                    var key = new byte[32];
                    RandomNumberGenerator.Fill(key);
                    return key;
                }
            }
            """;

        var asset = TestInventory.Asset("CSPRNG", source);

        Assert.Equal(CryptoPrimitive.Drbg, asset.Primitive);
        Assert.Equal(QuantumStatus.QuantumResistant, asset.QuantumStatus);
        Assert.Equal(new[] { CryptoFunction.Generate }, asset.Functions);
        Assert.False(asset.AtRisk);
    }

    [Fact]
    public void SystemRandom_IsAClassicallyWeakGenerator_AndCarriesTheWeakRandomnessFinding()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            public static class Sample
            {
                public static void Configure(Aes aes)
                {
                    var random = new Random();
                    var key = new byte[32];
                    random.NextBytes(key);
                    aes.Key = key;
                }
            }
            """;

        var asset = TestInventory.Asset(TestInventory.Of(source), "System.Random");

        Assert.Equal(CryptoPrimitive.Drbg, asset.Primitive);
        Assert.Equal(QuantumStatus.ClassicallyWeak, asset.QuantumStatus);
        Assert.Equal(0, asset.ClassicalSecurityLevel);
        Assert.Equal(new[] { "CRY004" }, asset.RelatedRuleIds);
    }

    [Fact]
    public void RandomShared_HasNoCreationSite_ButIsStillCollected()
    {
        const string source = """
            using System;

            public static class Sample
            {
                public static int Pick() => Random.Shared.Next(1000);
            }
            """;

        var asset = TestInventory.Asset("System.Random", source);

        Assert.Equal(CryptoPrimitive.Drbg, asset.Primitive);
        Assert.Contains(CryptoFunction.Generate, asset.Functions);
    }

    // ---- Asimetrik ----

    [Fact]
    public void RsaCreate_RecordsKeySizeAndIsQuantumVulnerable()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Sign(byte[] data)
                {
                    using var rsa = RSA.Create(2048);
                    return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }
            }
            """;

        var asset = TestInventory.Asset(TestInventory.Of(source), "RSA-2048");

        Assert.Equal(CryptoPrimitive.Pke, asset.Primitive);
        Assert.Equal(QuantumStatus.QuantumVulnerable, asset.QuantumStatus);
        Assert.Equal(2048, asset.KeySizeBits);
        // NIST SP 800-57: 2048 bit modül ≈ 112 bit klasik güvenlik.
        Assert.Equal(112, asset.ClassicalSecurityLevel);
        // Shor algoritması kuantum güvenliği bırakmaz.
        Assert.Equal(0, asset.NistQuantumSecurityLevel);
        Assert.Equal(CryptoPadding.Pkcs1V15, asset.Padding);
        Assert.Equal("PKCS1-v1.5", asset.PaddingName);
        Assert.Contains(CryptoFunction.Sign, asset.Functions);
        Assert.True(asset.AtRisk);
        Assert.Contains("CRY005", asset.RelatedRuleIds);
    }

    [Fact]
    public void Rsa1024_GetsALowerClassicalSecurityLevel()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static AsymmetricAlgorithm Weak() => new RSACryptoServiceProvider(1024);
            }
            """;

        var asset = TestInventory.Asset(TestInventory.Of(source), "RSA-1024");

        Assert.Equal(1024, asset.KeySizeBits);
        Assert.Equal(80, asset.ClassicalSecurityLevel);
    }

    [Fact]
    public void EcdsaCreate_RecordsTheNamedCurve()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Sign(byte[] data)
                {
                    using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                    return ecdsa.SignData(data, HashAlgorithmName.SHA384);
                }
            }
            """;

        var asset = TestInventory.Asset(TestInventory.Of(source), "ECDSA-nistP384");

        Assert.Equal(CryptoPrimitive.Signature, asset.Primitive);
        Assert.Equal("nistP384", asset.Curve);
        Assert.Equal("nistP384", asset.ParameterSetIdentifier);
        // Eliptik eğri: klasik güvenlik düzeyi eğri boyunun yarısı.
        Assert.Equal(192, asset.ClassicalSecurityLevel);
        Assert.Equal(QuantumStatus.QuantumVulnerable, asset.QuantumStatus);
    }

    [Fact]
    public void EcdhKeyAgreement_IsCollected()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static ECDiffieHellman Create() => ECDiffieHellman.Create();
            }
            """;

        var asset = TestInventory.Asset(TestInventory.Of(source), "ECDH");

        Assert.Equal(CryptoPrimitive.KeyAgree, asset.Primitive);
        Assert.Equal(QuantumStatus.QuantumVulnerable, asset.QuantumStatus);
    }

    // ---- Adıyla seçim ve temsilciler ----

    [Theory]
    [InlineData("\"SHA256\"", "SHA-256")]
    [InlineData("\"SHA-256\"", "SHA-256")]
    [InlineData("\"MD5\"", "MD5")]
    [InlineData("\"3DES\"", "TripleDES")]
    public void AlgorithmSelectedByName_IsResolvedFromTheName(string literal, string expectedName)
    {
        var source = $$"""
            using System.Security.Cryptography;

            public static class Sample
            {
                public static object Create() => CryptoConfig.CreateFromName({{literal}});
            }
            """;

        var asset = TestInventory.Asset(TestInventory.Of(source), expectedName);

        Assert.Equal(expectedName, asset.Name);
    }

    [Fact]
    public void FactoryPassedAsADelegate_IsCollectedWhereItIsWritten()
    {
        const string source = """
            using System;
            using System.Collections.Generic;
            using System.Security.Cryptography;

            public static class Sample
            {
                public static readonly Dictionary<string, Func<HashAlgorithm>> Factories = new()
                {
                    ["legacy"] = SHA1.Create,
                    ["current"] = SHA256.Create,
                };
            }
            """;

        var inventory = TestInventory.Of(source);

        Assert.Equal(QuantumStatus.ClassicallyWeak, TestInventory.Asset(inventory, "SHA-1").QuantumStatus);
        Assert.Equal(QuantumStatus.QuantumResistant, TestInventory.Asset(inventory, "SHA-256").QuantumStatus);
    }

    [Fact]
    public void AlgorithmNameInACommentOrStringIsNotAnAsset()
    {
        const string source = """
            public static class Sample
            {
                // MD5 artik kullanilmiyor, DES de kaldirildi.
                public const string Note = "MD5 ve SHA1 yasak";

                public static string Describe() => Note;
            }
            """;

        Assert.Empty(TestInventory.Of(source).Assets);
    }

    // ---- Birleştirme ve ayırma ----

    [Fact]
    public void SameAlgorithmInTwoFiles_IsOneAssetWithTwoOccurrences()
    {
        const string first = """
            using System.Security.Cryptography;

            public static class A
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        const string second = """
            using System.Security.Cryptography;

            public static class B
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var inventory = TestInventory.Scan(("A.cs", first), ("B.cs", second)).Inventory;
        var asset = TestInventory.Asset(inventory, "SHA-256");

        Assert.Equal(2, asset.Occurrences.Length);
        Assert.Equal(new[] { "A.cs", "B.cs" }, asset.Occurrences.Select(occurrence => occurrence.File).ToArray());
    }

    [Fact]
    public void SameAlgorithmWithDifferentModes_AreSeparateAssets()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static SymmetricAlgorithm Safe()
                {
                    var aes = Aes.Create();
                    aes.Mode = CipherMode.CBC;
                    return aes;
                }

                public static SymmetricAlgorithm Unsafe()
                {
                    var aes = Aes.Create();
                    aes.Mode = CipherMode.ECB;
                    return aes;
                }
            }
            """;

        var inventory = TestInventory.Of(source);

        Assert.Equal(QuantumStatus.QuantumResistant, TestInventory.Asset(inventory, "AES-CBC").QuantumStatus);
        Assert.Equal(QuantumStatus.ClassicallyWeak, TestInventory.Asset(inventory, "AES-ECB").QuantumStatus);
    }

    [Fact]
    public void BomRefsAreUniqueAndCarryTheAssetKind()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                private static readonly byte[] EmbeddedKey = { 1, 2, 3, 4, 5, 6, 7, 8 };

                public static byte[] Digest(byte[] data) => SHA256.HashData(data);

                public static void Configure(Aes aes) => aes.Key = EmbeddedKey;
            }
            """;

        var inventory = TestInventory.Of(source);

        Assert.All(inventory.Assets, asset => Assert.NotEqual(string.Empty, asset.BomRef));
        Assert.Equal(
            inventory.Assets.Length,
            inventory.Assets.Select(asset => asset.BomRef).Distinct(StringComparer.Ordinal).Count());
        Assert.Contains(inventory.Assets, asset => asset.BomRef == "crypto/algorithm/sha-256");
        Assert.Contains(
            inventory.Assets,
            asset => asset.BomRef.StartsWith("crypto/related-crypto-material/", StringComparison.Ordinal));
    }

    // ---- Anahtar malzemesi ----

    [Fact]
    public void HardcodedKeyAndIv_BecomeRelatedCryptoMaterialAssets()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                private static readonly byte[] SecretKey = { 1, 2, 3, 4, 5, 6, 7, 8 };
                private static readonly byte[] FixedIv = { 9, 9, 9, 9, 9, 9, 9, 9 };

                public static void Configure(Aes aes)
                {
                    aes.Key = SecretKey;
                    aes.IV = FixedIv;
                }
            }
            """;

        var inventory = TestInventory.Of(source);

        var key = TestInventory.Asset(inventory, "Koda gömülü gizli anahtar");
        Assert.Equal(CryptoAssetType.RelatedCryptoMaterial, key.AssetType);
        Assert.Equal(RelatedCryptoMaterialType.SecretKey, key.MaterialType);
        Assert.Equal(QuantumStatus.ClassicallyWeak, key.QuantumStatus);
        Assert.Equal(new[] { "CRY003" }, key.RelatedRuleIds);

        var iv = TestInventory.Asset(inventory, "Koda gömülü IV");
        Assert.Equal(RelatedCryptoMaterialType.InitializationVector, iv.MaterialType);
    }

    [Fact]
    public void HardcodedPassword_IsClassifiedAsAPassword()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Derive(byte[] salt)
                {
                    const string password = "hunter2-cok-gizli";
                    using var kdf = new Rfc2898DeriveBytes(password, salt, 1000, HashAlgorithmName.SHA256);
                    return kdf.GetBytes(32);
                }
            }
            """;

        var asset = TestInventory.Asset(TestInventory.Of(source), "Koda gömülü parola");

        Assert.Equal(RelatedCryptoMaterialType.Password, asset.MaterialType);
        Assert.Equal(new[] { "CRY003" }, asset.RelatedRuleIds);
    }

    // ---- Kapsam ve geriye dönük uyum ----

    [Fact]
    public void FileWithoutCryptography_HasAnEmptyInventory()
    {
        const string source = """
            using System;

            public static class Sample
            {
                public static int Add(int left, int right) => left + right;
            }
            """;

        var inventory = TestInventory.Of(source);

        Assert.True(inventory.Collected);
        Assert.Empty(inventory.Assets);
        Assert.Equal(0, inventory.TotalCount);
        Assert.Equal(0, inventory.AtRiskCount);
    }

    [Fact]
    public void InventoryIsNotCollectedUnlessRequested()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var result = new CryptoScanner().ScanSources(
            new[] { new SourceFile("Test.cs", source) },
            new ScanRequest { RootPath = "." });

        Assert.False(result.Inventory.Collected);
        Assert.Empty(result.Inventory.Assets);
    }

    [Fact]
    public void InventoryPassDoesNotChangeTheFindings()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            public static class Sample
            {
                private static readonly byte[] EmbeddedKey = { 1, 2, 3, 4, 5, 6, 7, 8 };

                public static byte[] Legacy(byte[] data)
                {
                    var aes = Aes.Create();
                    aes.Mode = CipherMode.ECB;
                    aes.Key = EmbeddedKey;
                    return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
                }

                public static byte[] Hash(byte[] data) => MD5.HashData(data);

                public static int Token() => new Random().Next();

                public static AsymmetricAlgorithm Key() => RSA.Create(2048);
            }
            """;

        var sources = new[] { new SourceFile("Test.cs", source) };
        var scanner = new CryptoScanner();

        var withoutInventory = scanner.ScanSources(sources, new ScanRequest { RootPath = "." });
        var withInventory = scanner.ScanSources(
            sources,
            new ScanRequest { RootPath = ".", CollectInventory = true });

        // Finding bir record ama RelatedLines bir dizi: record esitligi diziyi
        // basvuruya gore karsilastirir. Bu yuzden alan alan karsilastiriyoruz.
        Assert.Equal(Describe(withoutInventory.Findings), Describe(withInventory.Findings));
        Assert.NotEmpty(withInventory.Inventory.Assets);

        static string[] Describe(ImmutableArray<Finding> findings)
            => findings
                .Select(finding =>
                    $"{finding.RuleId}|{finding.File}|{finding.Line}|{finding.Column}|"
                    + $"{finding.Severity}|{finding.Algorithm}|"
                    + $"{string.Join("+", finding.RelatedLines ?? Array.Empty<int>())}|{finding.Message}")
                .ToArray();
    }

    [Fact]
    public void SummaryCountsSplitAssetsByQuantumStatus()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Modern(byte[] data) => SHA256.HashData(data);

                public static byte[] Legacy(byte[] data) => MD5.HashData(data);

                public static AsymmetricAlgorithm Asymmetric() => RSA.Create(2048);
            }
            """;

        var inventory = TestInventory.Of(source);

        Assert.Equal(3, inventory.TotalCount);
        Assert.Equal(1, inventory.QuantumResistantCount);
        Assert.Equal(1, inventory.ClassicallyWeakCount);
        Assert.Equal(1, inventory.QuantumVulnerableCount);
        // Riskli = bulgu üretmiş ya da zayıf sınıflandırılmış.
        Assert.Equal(2, inventory.AtRiskCount);
        Assert.Equal(inventory.Assets.Sum(asset => asset.Occurrences.Length), inventory.OccurrenceCount);
    }

    [Fact]
    public void EveryCollectedAssetHasANameAndAtLeastOneOccurrence()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            public static class Sample
            {
                public static void Everything(byte[] data, byte[] key, byte[] salt)
                {
                    _ = SHA512.HashData(data);
                    _ = new HMACSHA384(key).ComputeHash(data);
                    _ = new Rfc2898DeriveBytes("p", salt, 1000, HashAlgorithmName.SHA512).GetBytes(16);
                    _ = ECDsa.Create();
                    _ = DSA.Create(1024);
                    _ = new Random().Next();
                    _ = RandomNumberGenerator.GetBytes(16);
                    _ = TripleDES.Create();
                }
            }
            """;

        var inventory = TestInventory.Of(source);

        Assert.NotEmpty(inventory.Assets);
        Assert.All(inventory.Assets, asset =>
        {
            Assert.False(string.IsNullOrWhiteSpace(asset.Name));
            Assert.False(string.IsNullOrWhiteSpace(asset.Family));
            Assert.NotEmpty(asset.Occurrences);
            Assert.NotEqual(QuantumStatus.Unknown, asset.QuantumStatus);
        });
    }

    [Fact]
    public void AssetsAreSortedDeterministically()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static void Use(byte[] data)
                {
                    _ = SHA512.HashData(data);
                    _ = MD5.HashData(data);
                    _ = SHA256.HashData(data);
                }
            }
            """;

        var first = TestInventory.Names(TestInventory.Of(source));
        var second = TestInventory.Names(TestInventory.Of(source));

        Assert.Equal(first, second);
        Assert.Equal(new[] { "MD5", "SHA-256", "SHA-512" }, first);
    }

    [Fact]
    public void OccurrencesCarryFileLineColumnAndEnclosingSymbol()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Digest(byte[] data) => SHA256.HashData(data);
            }
            """;

        var asset = TestInventory.Asset("SHA-256", source, "src/Vault.cs");
        var occurrence = Assert.Single(asset.Occurrences);

        Assert.Equal("src/Vault.cs", occurrence.File);
        Assert.Equal(TestScan.LineOf(source, "SHA256.HashData"), occurrence.Line);
        Assert.True(occurrence.Column > 0);
        Assert.True(occurrence.Offset > 0);
        Assert.Equal("Vault.Digest", occurrence.Symbol);
        Assert.Equal(OccurrenceKind.Introduction, occurrence.Kind);
    }

    [Fact]
    public void RuleFilterDoesNotSuppressTheInventory()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static byte[] Digest(byte[] data) => MD5.HashData(data);
            }
            """;

        // Yalnızca CRY002 çalışıyor: MD5 bulgusu yok ama varlık envanterde.
        var result = new CryptoScanner().ScanSources(
            new[] { new SourceFile("Test.cs", source) },
            new ScanRequest
            {
                RootPath = ".",
                RuleIds = ImmutableArray.Create("CRY002"),
                CollectInventory = true,
            });

        var asset = TestInventory.Asset(result.Inventory, "MD5");

        Assert.Empty(result.Findings);
        Assert.Empty(asset.RelatedRuleIds);
        // Bulgu olmasa bile zayıf sınıflandırma riskli saymaya yeter.
        Assert.True(asset.AtRisk);
    }
}
