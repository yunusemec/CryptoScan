using CryptoScan.Core.Model;

namespace CryptoScan.Tests;

/// <summary>CRY001 — eski/kırık algoritma kuralının testleri.</summary>
public class BrokenAlgorithmRuleTests
{
    [Fact]
    public void Md5Create_IsReportedAtCreationLine()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Hashing
            {
                public static string Fingerprint(string input)
                {
                    using var md5 = MD5.Create();
                    return Convert.ToHexString(md5.ComputeHash(Encoding.UTF8.GetBytes(input)));
                }
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "MD5.Create()"), finding.Line);
        Assert.Equal("MD5", finding.Algorithm);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Contains("MD5", finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void DerivedTypeConstruction_IsReportedWithFamilyName()
    {
        // SHA1Managed → SHA1 → HashAlgorithm: aile taban zincirinden tanınıyor.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Hashing
            {
                public static byte[] Hash(byte[] data)
                {
                    HashAlgorithm algorithm = new SHA1Managed();
                    return algorithm.ComputeHash(data);
                }
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "new SHA1Managed()"), finding.Line);
        Assert.Equal("SHA1", finding.Algorithm);
    }

    [Fact]
    public void StaticOneShotHash_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Hashing
            {
                public static byte[] Hash(byte[] data) => SHA1.HashData(data);
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "SHA1.HashData(data)"), finding.Line);
        Assert.Equal("SHA1", finding.Algorithm);
    }

    [Fact]
    public void AliasedType_IsReported()
    {
        // Kaynakta "MD5.Create" yazmıyor: tespit sembol çözümlemesiyle olmalı.
        const string source = """
            using Digest = System.Security.Cryptography.MD5;

            namespace Sample;

            public static class Hashing
            {
                public static byte[] Hash(byte[] data)
                {
                    using var digest = Digest.Create();
                    return digest.ComputeHash(data);
                }
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "Digest.Create()"), finding.Line);
        Assert.Equal("MD5", finding.Algorithm);
    }

    [Fact]
    public void HmacWithBrokenHash_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Mac
            {
                public static byte[] Sign(byte[] key, byte[] data)
                {
                    using var mac = new HMACSHA1(key);
                    return mac.ComputeHash(data);
                }
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "new HMACSHA1(key)"), finding.Line);
        Assert.Equal("HMACSHA1", finding.Algorithm);
    }

    [Fact]
    public void FactoryMethodPerSwitchArm_IsReportedOncePerArm()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class CipherFactory
            {
                public static SymmetricAlgorithm Create(string kind) => kind switch
                {
                    "des" => DES.Create(),
                    "3des" => TripleDES.Create(),
                    _ => Aes.Create(),
                };
            }
            """;

        var findings = TestScan.RunRule("CRY001", source);

        Assert.Equal(2, findings.Length);
        Assert.Equal(new[] { "DES", "TripleDES" }, findings.Select(finding => finding.Algorithm).ToArray());
    }

    [Fact]
    public void AlgorithmSelectedByNameString_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Hashing
            {
                public static HashAlgorithm Create() => HashAlgorithm.Create("MD5");
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "HashAlgorithm.Create(\"MD5\")"), finding.Line);
        Assert.Equal("MD5", finding.Algorithm);
    }

    [Fact]
    public void AlgorithmNameFromConstant_IsResolvedBySemanticModel()
    {
        // Ad bir const üzerinden geliyor: metin eşlemesi değil, sabit değer çözümlemesi.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Hashing
            {
                private const string Preferred = "SHA-1";

                public static object Create() => CryptoConfig.CreateFromName(Preferred);
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "CryptoConfig.CreateFromName(Preferred)"), finding.Line);
    }

    [Fact]
    public void HashAlgorithmNameMember_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Signing
            {
                public static byte[] Sign(RSA rsa, byte[] data)
                    => rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "HashAlgorithmName.SHA1"), finding.Line);
        Assert.Equal("SHA1", finding.Algorithm);
    }

    [Fact]
    public void ModernAlgorithms_AreNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Hashing
            {
                public static byte[] Hash(byte[] data) => SHA256.HashData(data);

                public static byte[] Mac(byte[] key, byte[] data) => HMACSHA256.HashData(key, data);

                public static HashAlgorithm Create() => SHA512.Create();

                public static SymmetricAlgorithm Cipher() => Aes.Create();

                public static HashAlgorithm FromName() => HashAlgorithm.Create("SHA256");
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY001", source));
    }

    [Fact]
    public void AlgorithmNamesInCommentsStringsAndIdentifiers_AreNotReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Hashing
            {
                // MD5 ve SHA1 artık kullanılmıyor; bu sınıf SHA-256 kullanır.
                private const string LegacyNote = "MD5/SHA1 desteği kaldırıldı";

                public static string Describe()
                {
                    var md5Hash = "DES";
                    var sha1Label = nameof(MD5);
                    Console.WriteLine(LegacyNote + md5Hash + sha1Label);
                    return md5Hash;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY001", source));
    }

    [Fact]
    public void ComparisonsAndGuards_AreNotReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Policy
            {
                public static void Require(HashAlgorithmName name, string requested)
                {
                    if (name == HashAlgorithmName.SHA1 || requested == "MD5")
                    {
                        throw new NotSupportedException("Zayıf özet reddedildi.");
                    }
                }

                public static bool IsWeak(HashAlgorithmName name) => name switch
                {
                    _ when name == HashAlgorithmName.MD5 => true,
                    _ => false,
                };
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY001", source));
    }

    [Fact]
    public void UsingAnAlgorithmReceivedAsParameter_IsNotReportedAgain()
    {
        // Konum sözleşmesi: bulgu, nesnenin oluşturulduğu satıra konur.
        // Burada oluşturma yok, yalnızca kullanım var.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Hashing
            {
                public static byte[] Hash(MD5 algorithm, byte[] data) => algorithm.ComputeHash(data);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY001", source));
    }

    [Fact]
    public void AlgorithmSelectedAsAMethodGroup_IsReported()
    {
        // Cagri yok: fabrika metot grubu olarak kaydediliyor. Algoritma burada
        // seciliyor, bulgu da bu satirda.
        const string source = """
            using System;
            using System.Collections.Generic;
            using System.Security.Cryptography;

            namespace Sample;

            public static class HashFactories
            {
                private static readonly Dictionary<string, Func<HashAlgorithm>> Factories = new()
                {
                    ["compat"] = SHA1.Create,
                    ["modern"] = SHA256.Create,
                };

                public static HashAlgorithm Create(string name) => Factories[name]();
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "[\"compat\"] = SHA1.Create,"), finding.Line);
        Assert.Equal("SHA1", finding.Algorithm);
    }

    [Fact]
    public void AlgorithmSelectedAsAGenericTypeArgument_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Mac
            {
                private static byte[] Sign<T>(byte[] key, byte[] data)
                    where T : HMAC, new()
                {
                    using var mac = new T();
                    mac.Key = key;
                    return mac.ComputeHash(data);
                }

                public static byte[] SignLegacy(byte[] key, byte[] data) => Sign<HMACMD5>(key, data);

                public static byte[] SignModern(byte[] key, byte[] data) => Sign<HMACSHA256>(key, data);
            }
            """;

        var finding = TestScan.Single("CRY001", source);

        Assert.Equal(TestScan.LineOf(source, "Sign<HMACMD5>(key, data)"), finding.Line);
        Assert.Equal("HMACMD5", finding.Algorithm);
    }
}
