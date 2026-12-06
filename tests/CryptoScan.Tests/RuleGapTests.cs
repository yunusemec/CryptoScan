using CryptoScan.Core.Model;

namespace CryptoScan.Tests;

/// <summary>
/// T-007: v3/v4 ölçümünden kalan kural açıkları. Örnekler corpus'a bakılmadan,
/// açığın genel tarifinden yazıldı (K-12).
/// </summary>
public class RuleGapTests
{
    // ---- Açık 1: arayüz/soyut üye arkasındaki doldurma ----

    private static string FilledThroughInterface(string implementation) => $$"""
        using System;
        using System.Security.Cryptography;

        namespace Sample;

        public interface INonceSource
        {
            void Populate(byte[] destination);
        }

        {{implementation}}

        public sealed class EnvelopeSealer
        {
            private readonly INonceSource _source;

            public EnvelopeSealer(INonceSource source) => _source = source;

            public byte[] Seal(byte[] key, byte[] payload)
            {
                var iv = new byte[16];
                _source.Populate(iv);

                using var aes = Aes.Create();
                aes.Key = key;
                return aes.EncryptCbc(payload, iv);
            }
        }
        """;

    [Fact]
    public void BufferFilledThroughInterface_WithSecureImplementation_IsNotReported()
    {
        var source = FilledThroughInterface("""
            public sealed class SystemNonceSource : INonceSource
            {
                public void Populate(byte[] destination) => RandomNumberGenerator.Fill(destination);
            }
            """);

        Assert.Empty(TestScan.Run(source).Where(f => f.RuleId is "CRY003" or "CRY004"));
    }

    [Fact]
    public void BufferFilledThroughInterface_WithoutVisibleImplementation_IsNotReported()
    {
        // Uygulama başka bir derlemede: tampon bilinmeyen bir yerde dolduruluyor, "tümü sıfır" denemez.
        var source = FilledThroughInterface(string.Empty);

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void BufferFilledThroughInterface_WithSystemRandomImplementation_IsWeakRandomness()
    {
        var source = FilledThroughInterface("""
            public sealed class FastNonceSource : INonceSource
            {
                private readonly Random _random = new();

                public void Populate(byte[] destination) => _random.NextBytes(destination);
            }
            """);

        var findings = TestScan.Run(source).Where(f => f.RuleId is "CRY003" or "CRY004").ToArray();
        var finding = Assert.Single(findings);
        Assert.Equal("CRY004", finding.RuleId);
        Assert.Equal(TestScan.LineOf(source, "_random.NextBytes(destination)"), finding.Line);
    }

    [Fact]
    public void BufferFilledThroughAbstractMember_WithSystemRandomOverride_IsWeakRandomness()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public abstract class SaltSource
            {
                public abstract void Generate(Span<byte> destination);
            }

            public sealed class SeededSaltSource : SaltSource
            {
                private readonly Random _random = new(42);

                public override void Generate(Span<byte> destination) => _random.NextBytes(destination);
            }

            public static class PasswordHasher
            {
                public static byte[] Hash(string password, SaltSource source)
                {
                    var salt = new byte[16];
                    source.Generate(salt);
                    return Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);
                }
            }
            """;

        var findings = TestScan.Run(source).Where(f => f.RuleId is "CRY003" or "CRY004").ToArray();
        var finding = Assert.Single(findings);
        Assert.Equal("CRY004", finding.RuleId);
        Assert.Equal(TestScan.LineOf(source, "_random.NextBytes(destination)"), finding.Line);
    }

    [Fact]
    public void BufferOnlyReadThroughInterface_IsStillReported()
    {
        // Görünen tek uygulama tamponu yalnızca okuyor (günlükleme): IV hâlâ tümü sıfır.
        var source = FilledThroughInterface("""
            public sealed class AuditingNonceSource : INonceSource
            {
                public void Populate(byte[] destination) => Console.WriteLine(Convert.ToHexString(destination));
            }
            """);

        var finding = TestScan.Single("CRY003", source);
        Assert.Equal(TestScan.LineOf(source, "var iv = new byte[16];"), finding.Line);
    }

    // ---- Açık 3: herkesçe bilinebilen parçalardan kurulan anahtar ----

    private static string KeyFrom(string material) => $$"""
        using System;
        using System.Security.Cryptography;
        using System.Text;

        namespace Sample;

        public static class LocalProtector
        {
            public static byte[] Protect(string tenantId, Func<string, string> settings, byte[] payload)
            {
                using var aes = Aes.Create();
                aes.Key = SHA256.HashData(Encoding.UTF8.GetBytes({{material}}));
                return aes.EncryptCbc(payload, RandomNumberGenerator.GetBytes(16));
            }
        }
        """;

    [Theory]
    [InlineData("$\"{Environment.MachineName}:{DateTime.UtcNow:yyyyMM}\"")]
    [InlineData("Environment.UserName + \"-\" + DateTime.Today.Year")]
    [InlineData("string.Concat(Environment.MachineName, \"|\", DateTimeOffset.UtcNow.ToString(\"yyyy-MM\"))")]
    [InlineData("\"local-store:\" + Environment.MachineName")]
    public void KeyBuiltFromPublicValues_IsPredictable(string material)
    {
        var source = KeyFrom(material);

        var finding = TestScan.Single("CRY003", source);
        Assert.Equal(TestScan.LineOf(source, "aes.Key = SHA256.HashData"), finding.Line);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Contains("bilinebilen", finding.Message);
    }

    [Theory]
    [InlineData("$\"{tenantId}:{Environment.MachineName}\"")]
    [InlineData("settings(\"Protector:Secret\") + Environment.MachineName")]
    [InlineData("Environment.MachineName + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))")]
    public void KeyWithAnUnknownOrSecretPart_IsNotReported(string material)
        => Assert.Empty(TestScan.RunRule("CRY003", KeyFrom(material)));

    [Fact]
    public void SecretNamedFieldFromPublicValues_IsPredictable()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Settings
            {
                public static readonly string MasterKey = Environment.MachineName + "-" + Environment.UserName;
            }
            """;

        var finding = TestScan.Single("CRY003", source);
        Assert.Equal(Severity.High, finding.Severity);
    }

    // ---- Açık 2: çıktı tamponunu dolduran BCL çağrıları ----

    [Theory]
    [InlineData("SHA256.HashData(seed, key);")]
    [InlineData("SHA512.HashData(seed, key.AsSpan(0, 32));")]
    [InlineData("HMACSHA256.HashData(seed, seed, key);")]
    [InlineData("Rfc2898DeriveBytes.Pbkdf2(password, seed, key, 100_000, HashAlgorithmName.SHA256);")]
    [InlineData("HKDF.DeriveKey(HashAlgorithmName.SHA256, seed, key, seed, ReadOnlySpan<byte>.Empty);")]
    [InlineData("Convert.TryFromBase64String(password, key, out _);")]
    [InlineData("seed.AsSpan(0, 32).CopyTo(key);")]
    public void KeyFilledByFrameworkOutputSpan_IsNotReported(string fill)
    {
        var source = $$"""
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class KeyDeriver
            {
                public static byte[] Seal(string password, byte[] seed, byte[] payload)
                {
                    var key = new byte[32];
                    {{fill}}

                    using var aes = Aes.Create();
                    aes.Key = key;
                    return aes.EncryptCbc(payload, RandomNumberGenerator.GetBytes(16));
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void StackallocKeyFilledByHashData_IsNotReported()
    {
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class KeyDeriver
            {
                public static byte[] Seal(byte[] seed, byte[] payload, byte[] nonce)
                {
                    Span<byte> key = stackalloc byte[32];
                    SHA256.HashData(seed, key);

                    var cipherText = new byte[payload.Length];
                    var tag = new byte[16];
                    using var gcm = new AesGcm(key, 16);
                    gcm.Encrypt(nonce, payload, cipherText, tag);
                    return cipherText;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void KeyOnlyReadByHashData_IsStillReported()
    {
        // Tampon özetin girdisi (kaynak) olarak kullanılıyor, hedefi değil: hâlâ tümü sıfır.
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class KeyDeriver
            {
                public static byte[] Seal(byte[] payload)
                {
                    var key = new byte[32];
                    var digest = SHA256.HashData(key);

                    using var aes = Aes.Create();
                    aes.Key = key;
                    return aes.EncryptCbc(payload, digest.AsSpan(0, 16).ToArray());
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);
        Assert.Equal(TestScan.LineOf(source, "var key = new byte[32];"), finding.Line);
    }
}
