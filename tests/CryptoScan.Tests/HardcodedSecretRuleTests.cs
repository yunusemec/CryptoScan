using CryptoScan.Core.Model;

namespace CryptoScan.Tests;

/// <summary>CRY003 — koda gömülü anahtar/IV kuralının testleri.</summary>
public class HardcodedSecretRuleTests
{
    [Fact]
    public void InlineKeyArray_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static ICryptoTransform Create()
                {
                    using var aes = Aes.Create();
                    aes.Key = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
                    return aes.CreateEncryptor();
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "aes.Key = new byte[]"), finding.Line);
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.Equal("AES", finding.Algorithm);
    }

    [Fact]
    public void KeyFromConstantString_IsReportedAtTheConstantDeclaration()
    {
        // Konum sözleşmesi: bulgu, değerin kullanıldığı satırda değil
        // literal'in tanımlandığı satırda.
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                private const string SecretKey = "0123456789abcdef";

                public static ICryptoTransform Create()
                {
                    using var aes = Aes.Create();
                    aes.Key = Encoding.UTF8.GetBytes(SecretKey);
                    return aes.CreateEncryptor();
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "private const string SecretKey"), finding.Line);
        Assert.Equal(
            new[] { TestScan.LineOf(source, "aes.Key = Encoding.UTF8.GetBytes(SecretKey);") },
            finding.RelatedLines);
    }

    [Fact]
    public void KeyFromBase64Literal_IsReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes)
                {
                    aes.Key = Convert.FromBase64String("c2VjcmV0LWtleS0xMjM0NTY3ODkwMTI=");
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "Convert.FromBase64String"), finding.Line);
    }

    [Fact]
    public void LiteralPasswordAndSaltGoingToPbkdf2_AreBothReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Derivation
            {
                private static readonly byte[] Salt = new byte[] { 10, 20, 30, 40, 50, 60, 70, 80 };

                public static byte[] Derive()
                {
                    using var derive = new Rfc2898DeriveBytes("P@ssw0rd!", Salt, 100000, HashAlgorithmName.SHA256);
                    return derive.GetBytes(32);
                }
            }
            """;

        var findings = TestScan.RunRule("CRY003", source);

        Assert.Equal(2, findings.Length);
        Assert.Contains(findings, finding => finding.Line == TestScan.LineOf(source, "private static readonly byte[] Salt"));
        Assert.Contains(findings, finding => finding.Line == TestScan.LineOf(source, "new Rfc2898DeriveBytes("));
    }

    [Fact]
    public void BufferThatIsNeverFilled_IsReportedAsPredictable()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static ICryptoTransform Create(byte[] key)
                {
                    using var aes = Aes.Create();
                    aes.Key = key;
                    var iv = new byte[16];
                    aes.IV = iv;
                    return aes.CreateEncryptor();
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "var iv = new byte[16];"), finding.Line);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Contains("sıfır", finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void KeyReturnedByAHelperMethod_IsReportedAtTheLiteral()
    {
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                private static byte[] BuildKey() => Encoding.ASCII.GetBytes("hardcoded-key-32");

                public static void Configure(Aes aes)
                {
                    aes.Key = BuildKey();
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "private static byte[] BuildKey()"), finding.Line);
    }

    [Fact]
    public void KeyPassedToCreateEncryptor_IsReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static ICryptoTransform Create(Aes aes)
                    => aes.CreateEncryptor(Convert.FromHexString("00112233445566778899aabbccddeeff"), new byte[16]);
            }
            """;

        var findings = TestScan.RunRule("CRY003", source);

        // Aynı satırda iki sorun var (gömülü anahtar + sıfır IV); satır bazında tek bulgu.
        var finding = Assert.Single(findings);
        Assert.Equal(TestScan.LineOf(source, "aes.CreateEncryptor("), finding.Line);
    }

    [Fact]
    public void DeclaredSecretConstant_IsReportedEvenWithoutASink()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Secrets
            {
                private const string MasterPassword = "Tr0ub4dor&3";

                public static HashAlgorithm Create() => SHA256.Create();
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "MasterPassword"), finding.Line);
    }

    [Fact]
    public void KeysFromOutsideTheCode_AreNotReported()
    {
        const string source = """
            using System;
            using System.IO;
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                public static void FromEnvironment(Aes aes)
                {
                    aes.Key = Convert.FromBase64String(Environment.GetEnvironmentVariable("AES_KEY"));
                }

                public static void FromFile(Aes aes, string path)
                {
                    aes.Key = File.ReadAllBytes(path);
                }

                public static void FromParameter(Aes aes, string password, byte[] salt)
                {
                    aes.Key = new Rfc2898DeriveBytes(password, salt, 100000, HashAlgorithmName.SHA256).GetBytes(32);
                    aes.IV = Encoding.UTF8.GetBytes(password)[..16];
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void BufferFilledWithASecureGenerator_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes)
                {
                    var key = RandomNumberGenerator.GetBytes(32);
                    var iv = new byte[16];
                    RandomNumberGenerator.Fill(iv);

                    aes.Key = key;
                    aes.IV = iv;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void BufferFilledFromAStream_IsNotReported()
    {
        // IV mesajın başından okunuyor: tampon sıfır kalmıyor.
        const string source = """
            using System.IO;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static void ReadIv(Aes aes, Stream input)
                {
                    var iv = new byte[16];
                    input.ReadExactly(iv, 0, iv.Length);
                    aes.IV = iv;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void NonSecretConstantsInACryptoFile_AreNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                private const string KeyVaultUrl = "https://vault.example.com/keys";
                private const string KeyName = "primary-signing-key";
                private const int KeySizeInBits = 256;

                public static void Configure(Aes aes, byte[] key)
                {
                    aes.KeySize = KeySizeInBits;
                    aes.Key = key;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void SecretLikeConstantInANonCryptoFile_IsNotReported()
    {
        const string source = """
            namespace Sample;

            public static class Headers
            {
                public const string ApiKeyHeader = "X-Api-Key";
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }
}
