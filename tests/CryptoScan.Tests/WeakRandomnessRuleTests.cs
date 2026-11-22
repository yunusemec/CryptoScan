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

    [Fact]
    public void RandomValueAssignedToASecurityNamedProperty_IsReported()
    {
        const string source = """
            using System;

            namespace Sample;

            public sealed class User
            {
                public string ResetToken { get; set; } = string.Empty;
            }

            public static class PasswordReset
            {
                public static void Start(User user)
                {
                    var random = new Random();
                    user.ResetToken = random.Next(100000, 999999).ToString();
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "user.ResetToken = random.Next"), finding.Line);
    }

    [Fact]
    public void ShufflingAnAnswerKey_IsNotReported()
    {
        // "answerKey" kriptografik anahtar degil; karistirma da guvenlik amaci tasimiyor.
        const string source = """
            using System;

            namespace Sample;

            public static class Quiz
            {
                public static void Shuffle(string[] answerKey)
                {
                    var random = new Random();

                    for (var index = answerKey.Length - 1; index > 0; index--)
                    {
                        var target = random.Next(index + 1);
                        (answerKey[index], answerKey[target]) = (answerKey[target], answerKey[index]);
                    }
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }

    [Fact]
    public void SecureTokenWithRandomBackoffInTheSameType_IsNotReported()
    {
        // Ayni sinifta hem CSPRNG ile token uretimi hem de Random ile bekleme
        // suresi olabilir: belirleyici olan sinifin/metodun adi degil, degerin
        // nereye gittigidir.
        const string source = """
            using System;
            using System.Security.Cryptography;
            using System.Threading;
            using System.Threading.Tasks;

            namespace Sample;

            public sealed class ApiTokenFactory
            {
                private readonly Random _backoff = new();

                public string CreateToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

                public async Task<string> CreateWithRetryAsync(int attempts)
                {
                    for (var attempt = 1; attempt < attempts; attempt++)
                    {
                        await Task.Delay(TimeSpan.FromMilliseconds(_backoff.Next(50, 250)));
                    }

                    return CreateToken();
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }

    [Fact]
    public void DictionaryKeyArgument_IsNotTreatedAsKeyMaterial()
    {
        // Dictionary<TKey, TValue>.Add(TKey key, ...): buradaki "key" sozluk
        // anahtari; kriptografik anahtar parametreleri somut tiptedir.
        const string source = """
            using System;
            using System.Collections.Generic;

            namespace Sample;

            public static class Quiz
            {
                public static Dictionary<string, string> Randomize(IEnumerable<string> questions)
                {
                    var random = new Random();
                    var shuffled = new Dictionary<string, string>();

                    foreach (var question in questions)
                    {
                        shuffled.Add(random.Next().ToString(), question);
                    }

                    return shuffled;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }

    [Fact]
    public void IntegerSortKeyIsNotASecurityValue()
    {
        // Kriptografik anahtar hicbir zaman tek bir sayi degildir: "int key"
        // siralama anahtaridir, anahtar malzemesi degil.
        const string source = """
            using System;
            using System.Collections.Generic;

            namespace Sample;

            public static class Quiz
            {
                public static List<string> Randomize(List<string> questions)
                {
                    var random = new Random();
                    var ordered = new SortedList<int, string>();

                    foreach (var question in questions)
                    {
                        var key = random.Next();
                        ordered.Add(key, question);
                    }

                    return new List<string>(ordered.Values);
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }

    [Fact]
    public void TokenBuiltWithAStringBuilder_IsReported()
    {
        // Deger StringBuilder uzerinden guvenlik adli metodun donusune akiyor;
        // Random ornegi kurucuyla disaridan geliyor.
        const string source = """
            using System;
            using System.Text;

            namespace Sample;

            public sealed class TokenService
            {
                private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

                private readonly Random _random;

                public TokenService(Random random) => _random = random;

                public string CreateApiToken()
                {
                    var builder = new StringBuilder();

                    for (var index = 0; index < 24; index++)
                    {
                        builder.Append(Alphabet[_random.Next(Alphabet.Length)]);
                    }

                    return builder.ToString();
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "builder.Append(Alphabet[_random.Next(Alphabet.Length)]);"), finding.Line);
    }

    [Fact]
    public void AsyncSecurityMethodReturningARandomValue_IsReported()
    {
        // "...Async" bas adi degistirmez: metot yine bir token uretiyor.
        const string source = """
            using System;
            using System.Threading.Tasks;

            namespace Sample;

            public static class PasswordReset
            {
                public static Task<string> CreateResetTokenAsync()
                    => Task.FromResult(Random.Shared.Next(100000, 999999).ToString());
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(TestScan.LineOf(source, "Random.Shared.Next(100000, 999999)"), finding.Line);
    }

    [Fact]
    public void StringBuilderForNonSecurityText_IsNotReported()
    {
        const string source = """
            using System;
            using System.Text;

            namespace Sample;

            public static class Report
            {
                public static string BuildSampleLine(Random random)
                {
                    var builder = new StringBuilder();
                    builder.Append("latency=");
                    builder.Append(random.Next(10, 90));
                    return builder.ToString();
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }

    [Fact]
    public void TokenBuiltThroughCharArrayAndStringConstructor_IsReported()
    {
        // Akis: _source.Next -> chars[i] = ... -> new string(chars) -> "ak_" + ...
        // -> guvenlik adli metodun donusu. Dizi degeri tasir, new string(char[])
        // ve birlestirme de deger tasiyicisidir.
        const string source = """
            using System;

            namespace Sample;

            public sealed class ApiKeyIssuer
            {
                private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";

                private readonly Random _source;

                public ApiKeyIssuer(Random source) => _source = source;

                public string IssueApiKey()
                {
                    var chars = new char[24];

                    for (var index = 0; index < chars.Length; index++)
                    {
                        chars[index] = Alphabet[_source.Next(Alphabet.Length)];
                    }

                    return "ak_" + new string(chars);
                }
            }
            """;

        var finding = TestScan.Single("CRY004", source);

        Assert.Equal(
            TestScan.LineOf(source, "chars[index] = Alphabet[_source.Next(Alphabet.Length)];"),
            finding.Line);
    }

    [Fact]
    public void NonSecurityTextBuiltTheSameWay_IsNotReported()
    {
        // Ayni kurulum, guvenlik amaci tasimayan bir hedef: bulgu yok.
        const string source = """
            using System;

            namespace Sample;

            public static class Placeholders
            {
                private const string Alphabet = "abcdefghijklmnopqrstuvwxyz";

                public static string BuildSampleLabel(Random random)
                {
                    var chars = new char[8];

                    for (var index = 0; index < chars.Length; index++)
                    {
                        chars[index] = Alphabet[random.Next(Alphabet.Length)];
                    }

                    return "label_" + new string(chars);
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY004", source));
    }
}
