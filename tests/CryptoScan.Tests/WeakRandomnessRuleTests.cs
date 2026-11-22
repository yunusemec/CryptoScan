using CryptoScan.Core.Model;

namespace CryptoScan.Tests;

/// <summary>CRY004 — zayıf rastgelelik (System.Random) kuralının testleri.</summary>
public class WeakRandomnessRuleTests
{
    [Fact]
    public void RandomFilledKey_IsReportedWhereTheValueIsProduced()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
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

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "random.NextBytes(key);"), finding.Line);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Equal("System.Random", finding.Algorithm);
        Assert.Equal(new[] { TestScan.LineOf(source, "aes.Key = key;") }, finding.RelatedLines);
    }

    [Fact]
    public void RandomSharedFilledSalt_IsReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Derivation
            {
                public static byte[] Derive(string password)
                {
                    var salt = new byte[16];
                    Random.Shared.NextBytes(salt);
                    using var derive = new Rfc2898DeriveBytes(password, salt, 100000, HashAlgorithmName.SHA256);
                    return derive.GetBytes(32);
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "Random.Shared.NextBytes(salt);"), finding.Line);
    }

    [Fact]
    public void TokenBuiltCharacterByCharacter_IsReported()
    {
        const string source = """
            using System;

            namespace Sample;

            public static class Tokens
            {
                private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

                public static string Create()
                {
                    var random = new Random();
                    var token = new char[24];
                    for (var index = 0; index < token.Length; index++)
                    {
                        token[index] = Alphabet[random.Next(Alphabet.Length)];
                    }

                    return new string(token);
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "Alphabet[random.Next(Alphabet.Length)]"), finding.Line);
    }

    [Fact]
    public void SecurityNamedMethodReturningRandomValue_IsReported()
    {
        const string source = """
            using System;

            namespace Sample;

            public static class OneTimeCodes
            {
                public static int GenerateOtp()
                {
                    var random = new Random();
                    return random.Next(100000, 999999);
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "return random.Next(100000, 999999);"), finding.Line);
    }

    [Fact]
    public void KeyProducedByAHelperMethod_IsReportedInsideTheHelper()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                private static byte[] BuildKey()
                {
                    var random = new Random(Environment.TickCount);
                    var bytes = new byte[32];
                    random.NextBytes(bytes);
                    return bytes;
                }

                public static void Configure(Aes aes)
                {
                    aes.Key = BuildKey();
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "random.NextBytes(bytes);"), finding.Line);
    }

    [Fact]
    public void BufferFilledThroughAHelperParameter_IsReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                private static void Fill(byte[] buffer)
                {
                    var random = new Random();
                    random.NextBytes(buffer);
                }

                public static void Configure(Aes aes)
                {
                    var key = new byte[32];
                    Fill(key);
                    aes.Key = key;
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "random.NextBytes(buffer);"), finding.Line);
    }

    [Fact]
    public void RandomDerivedIvInline_IsReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes, Random random)
                {
                    aes.IV = BitConverter.GetBytes(random.NextInt64());
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "random.NextInt64()"), finding.Line);
    }

    [Fact]
    public void NonCryptographicUsesOfRandom_AreNotReported()
    {
        const string source = """
            using System;
            using System.Collections.Generic;
            using System.Threading;
            using System.Threading.Tasks;

            namespace Sample;

            public static class Jitter
            {
                public static async Task RetryAsync(List<string> servers, int attempts)
                {
                    var random = new Random();

                    for (var attempt = 0; attempt < attempts; attempt++)
                    {
                        var delay = TimeSpan.FromMilliseconds(random.Next(100, 500));
                        await Task.Delay(delay);

                        var server = servers[random.Next(servers.Count)];
                        Console.WriteLine(server);
                    }
                }

                public static void Shuffle(int[] items)
                {
                    var random = new Random();

                    for (var index = items.Length - 1; index > 0; index--)
                    {
                        var swapIndex = random.Next(index + 1);
                        (items[index], items[swapIndex]) = (items[swapIndex], items[index]);
                    }
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }

    [Fact]
    public void SecureGeneratorForKeyMaterial_IsNotReported()
    {
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public static class Tokens
            {
                public static string Create()
                {
                    var token = RandomNumberGenerator.GetBytes(32);
                    return Convert.ToBase64String(token);
                }

                public static void Configure(Aes aes)
                {
                    var key = new byte[32];
                    RandomNumberGenerator.Fill(key);
                    aes.Key = key;
                }

                public static int Code() => RandomNumberGenerator.GetInt32(100000, 999999);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }

    [Fact]
    public void MeasurementNamesAreNotTreatedAsSecurityValues()
    {
        const string source = """
            using System;

            namespace Sample;

            public static class Sizes
            {
                public static int Pick()
                {
                    var random = new Random();
                    var keySize = random.Next(128, 256);
                    var tokenCount = random.Next(1, 10);
                    return keySize + tokenCount;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }
}
