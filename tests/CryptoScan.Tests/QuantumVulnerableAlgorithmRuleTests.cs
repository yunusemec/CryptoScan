using CryptoScan.Core.Model;

namespace CryptoScan.Tests;

/// <summary>CRY005 — kuantuma dayanıksız asimetrik algoritma kuralının testleri.</summary>
public class QuantumVulnerableAlgorithmRuleTests
{
    [Fact]
    public void RsaCreate_IsReportedAtCreationLine()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class KeyPairs
            {
                public static byte[] PublicKey()
                {
                    using var rsa = RSA.Create(2048);
                    return rsa.ExportRSAPublicKey();
                }
            }
            """;

        var finding = TestScan.Single("CRY005", source);

        Assert.Equal(TestScan.LineOf(source, "RSA.Create(2048)"), finding.Line);
        Assert.Equal("RSA", finding.Algorithm);
        Assert.Equal(Severity.Medium, finding.Severity);
    }

    [Fact]
    public void LegacyCspType_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class KeyPairs
            {
                public static AsymmetricAlgorithm Create() => new RSACryptoServiceProvider(1024);
            }
            """;

        var finding = TestScan.Single("CRY005", source);

        Assert.Equal(TestScan.LineOf(source, "new RSACryptoServiceProvider(1024)"), finding.Line);
        Assert.Equal("RSA", finding.Algorithm);
    }

    [Fact]
    public void EllipticCurveAlgorithms_AreReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Agreement
            {
                public static byte[] Sign(byte[] data)
                {
                    using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                    return signer.SignData(data, HashAlgorithmName.SHA256);
                }

                public static byte[] Derive(ECDiffieHellmanPublicKey other)
                {
                    using var exchange = ECDiffieHellman.Create();
                    return exchange.DeriveKeyMaterial(other);
                }
            }
            """;

        var findings = TestScan.RunRule("CRY005", source);

        Assert.Equal(2, findings.Length);
        Assert.Equal(new[] { "ECDsa", "ECDiffieHellman" }, findings.Select(finding => finding.Algorithm).ToArray());
    }

    [Fact]
    public void CertificateKeyAccess_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;
            using System.Security.Cryptography.X509Certificates;

            namespace Sample;

            public static class Certificates
            {
                public static byte[] Sign(X509Certificate2 certificate, byte[] data)
                {
                    using var key = certificate.GetRSAPrivateKey();
                    return key.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                }
            }
            """;

        var finding = TestScan.Single("CRY005", source);

        Assert.Equal(TestScan.LineOf(source, "certificate.GetRSAPrivateKey()"), finding.Line);
        Assert.Equal("RSA", finding.Algorithm);
    }

    [Fact]
    public void SignatureFormatter_IsReported()
    {
        // Formatlayıcı RSA/DSA'ya bağlıdır; rsa parametre olarak geldiği için
        // tek bulgu formatlayıcının oluşturulduğu satırda olmalı.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Signing
            {
                public static byte[] Sign(RSA rsa, byte[] hash)
                {
                    var formatter = new RSAPKCS1SignatureFormatter(rsa);
                    formatter.SetHashAlgorithm("SHA256");
                    return formatter.CreateSignature(hash);
                }
            }
            """;

        var finding = TestScan.Single("CRY005", source);

        Assert.Equal(TestScan.LineOf(source, "new RSAPKCS1SignatureFormatter(rsa)"), finding.Line);
    }

    [Fact]
    public void AlgorithmSelectedByName_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class KeyPairs
            {
                public static object Create() => CryptoConfig.CreateFromName("RSA");
            }
            """;

        var finding = TestScan.Single("CRY005", source);

        Assert.Equal(TestScan.LineOf(source, "CryptoConfig.CreateFromName(\"RSA\")"), finding.Line);
        Assert.Equal("RSA", finding.Algorithm);
    }

    [Fact]
    public void SymmetricAndHashAlgorithms_AreNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Symmetric
            {
                public static byte[] Encrypt(byte[] key, byte[] nonce, byte[] data)
                {
                    using var aes = new AesGcm(key, 16);
                    var cipherText = new byte[data.Length];
                    var tag = new byte[16];
                    aes.Encrypt(nonce, data, cipherText, tag);
                    return cipherText;
                }

                public static byte[] Hash(byte[] data) => SHA256.HashData(data);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY005", source));
    }

    [Fact]
    public void UsingAKeyReceivedAsParameter_IsNotReportedAgain()
    {
        // Konum sözleşmesi: yalnızca anahtarın koda girdiği satır bildirilir.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Signing
            {
                public static byte[] Sign(RSA rsa, byte[] data)
                    => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

                public static bool Verify(ECDsa key, byte[] data, byte[] signature)
                    => key.VerifyData(data, signature, HashAlgorithmName.SHA256);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY005", source));
    }

    [Fact]
    public void AlgorithmNamesInCommentsAndStrings_AreNotReported()
    {
        const string source = """
            using System;

            namespace Sample;

            public static class Notes
            {
                // RSA ve ECDsa kuantum sonrası geçişte değiştirilecek.
                private const string Plan = "RSA -> ML-KEM";

                public static void Print() => Console.WriteLine(Plan);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY005", source));
    }

    [Fact]
    public void AlgorithmRegisteredAsAMethodGroup_IsReportedAtTheRegistration()
    {
        // Bulgu kayit satirinda olmali; temsilcinin cagrildigi satir olusturma degil.
        const string source = """
            using System;
            using System.Collections.Generic;
            using System.Security.Cryptography;

            namespace Sample;

            public sealed class ProviderRegistry
            {
                private readonly Dictionary<string, Func<AsymmetricAlgorithm>> _factories = new();

                public void Register(string name, Func<AsymmetricAlgorithm> factory)
                    => _factories[name] = factory;

                public AsymmetricAlgorithm Create(string name)
                {
                    var factory = _factories[name];
                    return factory();
                }
            }

            public static class Bootstrap
            {
                public static void Configure(ProviderRegistry registry)
                {
                    registry.Register("software", ECDsa.Create);
                }
            }
            """;

        var finding = TestScan.Single("CRY005", source);

        Assert.Equal(TestScan.LineOf(source, "registry.Register(\"software\", ECDsa.Create);"), finding.Line);
        Assert.Equal("ECDsa", finding.Algorithm);
    }
}
