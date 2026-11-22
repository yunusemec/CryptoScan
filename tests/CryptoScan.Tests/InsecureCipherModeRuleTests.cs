using CryptoScan.Core.Model;

namespace CryptoScan.Tests;

/// <summary>CRY002 — güvensiz şifreleme modu (ECB) kuralının testleri.</summary>
public class InsecureCipherModeRuleTests
{
    [Fact]
    public void DirectModeAssignment_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static byte[] Encrypt(byte[] data, byte[] key)
                {
                    using var aes = Aes.Create();
                    aes.Key = key;
                    aes.Mode = CipherMode.ECB;
                    return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
                }
            }
            """;

        var finding = Assert.Single(TestScan.Run(source));

        Assert.Equal("CRY002", finding.RuleId);
        Assert.Equal(TestScan.DefaultPath, finding.File);
        Assert.Equal(TestScan.LineOf(source, "aes.Mode = CipherMode.ECB;"), finding.Line);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Equal("AES-ECB", finding.Algorithm);
        Assert.Contains("ECB", finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CbcMode_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes)
                {
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;
                }
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void AliasedCipherMode_IsReported()
    {
        // Metinde "CipherMode.ECB" hiç geçmiyor: tespit sembol çözümlemesiyle olmalı.
        const string source = """
            using System.Security.Cryptography;
            using Mode = System.Security.Cryptography.CipherMode;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(SymmetricAlgorithm algorithm)
                {
                    algorithm.Mode = Mode.ECB;
                }
            }
            """;

        var finding = Assert.Single(TestScan.Run(source));

        Assert.Equal("CRY002", finding.RuleId);
        Assert.Equal(TestScan.LineOf(source, "algorithm.Mode = Mode.ECB;"), finding.Line);
    }

    [Fact]
    public void OneShotEncryptEcb_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static byte[] Encrypt(byte[] data, byte[] key)
                {
                    using var aes = Aes.Create();
                    aes.Key = key;
                    return aes.EncryptEcb(data, PaddingMode.PKCS7);
                }
            }
            """;

        var finding = Assert.Single(TestScan.Run(source));

        Assert.Equal("CRY002", finding.RuleId);
        Assert.Equal(TestScan.LineOf(source, "aes.EncryptEcb("), finding.Line);
        Assert.Equal("AES-ECB", finding.Algorithm);
    }

    [Fact]
    public void OneShotDecryptEcb_OnTripleDes_NamesTheAlgorithm()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Legacy
            {
                public static byte[] Decrypt(TripleDES cipher, byte[] data)
                {
                    return cipher.DecryptEcb(data, PaddingMode.PKCS7);
                }
            }
            """;

        var finding = Assert.Single(TestScan.Run(source));

        Assert.Equal("TripleDES-ECB", finding.Algorithm);
    }

    [Fact]
    public void ConstFieldDeclaration_IsReportedOnceAtTheDeclaration()
    {
        // ECB koda sabit alanda giriyor; sonradan taşındığı satırlar ayrıca bildirilmemeli.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public sealed class Cipher
            {
                private const CipherMode DefaultMode = CipherMode.ECB;

                private readonly CipherMode _mode;

                public Cipher(CipherMode mode = DefaultMode) => _mode = mode;

                public void Configure(Aes aes) => aes.Mode = _mode;
            }
            """;

        var finding = Assert.Single(TestScan.Run(source));

        Assert.Equal(TestScan.LineOf(source, "DefaultMode = CipherMode.ECB;"), finding.Line);
    }

    [Fact]
    public void ReturnedFromHelper_IsReportedAtTheReturnStatement()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class ModeResolver
            {
                public static CipherMode Resolve(string profile)
                {
                    if (profile == "legacy")
                    {
                        return CipherMode.ECB;
                    }

                    return CipherMode.CBC;
                }
            }
            """;

        var finding = Assert.Single(TestScan.Run(source));

        Assert.Equal(TestScan.LineOf(source, "return CipherMode.ECB;"), finding.Line);
    }

    [Fact]
    public void NumericCastToEcb_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes) => aes.Mode = (CipherMode)2;
            }
            """;

        var finding = Assert.Single(TestScan.Run(source));

        Assert.Equal(TestScan.LineOf(source, "(CipherMode)2"), finding.Line);
    }

    [Fact]
    public void NumericCastToCbc_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes) => aes.Mode = (CipherMode)1;
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Theory]
    [InlineData("if (mode == CipherMode.ECB) { throw new CryptographicException(\"ECB yasak\"); }")]
    [InlineData("if (mode != CipherMode.ECB) { return; }")]
    [InlineData("if (mode.Equals(CipherMode.ECB)) { return; }")]
    [InlineData("if (mode is CipherMode.ECB) { return; }")]
    public void EcbInComparison_IsNotReported(string guard)
    {
        var source = $$"""
            using System.Security.Cryptography;

            namespace Sample;

            public static class Guard
            {
                public static void Check(CipherMode mode)
                {
                    {{guard}}
                }
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void EcbInSwitchCaseLabel_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Guard
            {
                public static void Check(CipherMode mode)
                {
                    switch (mode)
                    {
                        case CipherMode.ECB:
                            throw new CryptographicException("ECB desteklenmiyor.");
                        default:
                            return;
                    }
                }
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void EcbInSwitchExpressionArm_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Guard
            {
                public static bool IsAllowed(CipherMode mode) => mode switch
                {
                    CipherMode.ECB => false,
                    _ => true,
                };
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void NameofEcb_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Guard
            {
                public static string Forbidden() => nameof(CipherMode.ECB);
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void EcbOnlyInCommentsAndStrings_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                // Eskiden aes.Mode = CipherMode.ECB; kullaniliyordu, artik CBC.
                public const string Note = "CipherMode.ECB kullanmayin";

                public static void Configure(Aes aes)
                {
                    var ecbFreeMode = CipherMode.CBC;
                    aes.Mode = ecbFreeMode;
                }
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void UnrelatedTypeNamedCipherMode_IsNotReported()
    {
        // Aynı adı taşıyan kendi enum'u: metin aynı, sembol farklı.
        const string source = """
            namespace Sample.Ui;

            public enum CipherMode
            {
                None = 0,
                ECB = 2,
            }

            public static class Theme
            {
                public static CipherMode Selected = CipherMode.ECB;
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void TwoViolationsInOneFile_AreBothReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static byte[] Roundtrip(byte[] data, byte[] key)
                {
                    using var aes = Aes.Create();
                    aes.Key = key;
                    aes.Mode = CipherMode.ECB;
                    return aes.EncryptEcb(data, PaddingMode.PKCS7);
                }
            }
            """;

        var findings = TestScan.Run(source);

        Assert.Equal(2, findings.Length);
        Assert.All(findings, finding => Assert.Equal("CRY002", finding.RuleId));
        Assert.Equal(
            new[]
            {
                TestScan.LineOf(source, "aes.Mode = CipherMode.ECB;"),
                TestScan.LineOf(source, "aes.EncryptEcb("),
            },
            findings.Select(finding => finding.Line).ToArray());
    }

    [Fact]
    public void FileWithoutCryptography_IsNotReported()
    {
        const string source = """
            namespace Sample;

            public static class Greeter
            {
                public static string Greet(string name) => $"Merhaba {name}";
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Fact]
    public void EcbUsedAsALookupKey_IsNotReported()
    {
        // Rapor/politika tablosunda ECB bir satir adidir, sifreleyiciye verilen ayar degil.
        const string source = """
            using System.Collections.Generic;
            using System.Security.Cryptography;

            namespace Sample;

            public static class ModePolicy
            {
                private static readonly Dictionary<CipherMode, string> Banned = new()
                {
                    [CipherMode.ECB] = "desen sizdirir",
                };

                private static readonly Dictionary<CipherMode, string> Legacy = new()
                {
                    { CipherMode.ECB, "eski kayitlar" },
                };

                public static bool IsBanned(SymmetricAlgorithm algorithm)
                    => Banned.ContainsKey(algorithm.Mode) || Legacy.ContainsKey(algorithm.Mode);

                public static string Describe(Dictionary<CipherMode, string> notes) => notes[CipherMode.ECB];
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY002", source));
    }
}
