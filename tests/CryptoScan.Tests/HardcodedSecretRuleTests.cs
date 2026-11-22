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

    [Fact]
    public void KeyAssembledFromConstantParts_IsReportedWhereItIsAssembled()
    {
        // Parcalarin hepsi koda gomulu: anahtar da gomulu. Bulgu, parcalarin
        // tanimlandigi satirlara degil anahtarin kuruldugu satira konur.
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                private const string KeyPrefix = "super";
                private static readonly string KeySuffix = "secret-key-123";

                public static void Configure(Aes aes)
                {
                    aes.Key = Encoding.UTF8.GetBytes(KeyPrefix + KeySuffix);
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "aes.Key = Encoding.UTF8.GetBytes(KeyPrefix + KeySuffix);"), finding.Line);
    }

    [Fact]
    public void KeyProviderMethodsWithLiterals_AreReported()
    {
        // Anahtar bu dosyada bir kripto API'sine baglanmiyor; yine de koda gomulu.
        const string source = """
            using System;

            namespace Sample;

            public sealed class HardcodedKeyProvider
            {
                public byte[] GetKey() => Convert.FromBase64String("c2VjcmV0LWtleS0xMjM0NTY3ODkw");

                public byte[] GetIv() => Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
            }
            """;

        var findings = TestScan.RunRule("CRY003", source);

        Assert.Equal(2, findings.Length);
        Assert.Contains(findings, finding => finding.Line == TestScan.LineOf(source, "GetKey()"));
        Assert.Contains(findings, finding => finding.Line == TestScan.LineOf(source, "GetIv()"));
    }

    [Fact]
    public void LookupKeysAreNotTreatedAsKeyMaterial()
    {
        // "answerKey"/"cacheKey" kriptografik anahtar degil: arama/siralama anahtari.
        const string source = """
            using System.Collections.Generic;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Quiz
            {
                private const string CacheKey = "quiz-answers";
                private static readonly string[] AnswerKey = { "A", "B", "C" };

                public static string Lookup(Dictionary<string, string> cache, byte[] key, Aes aes)
                {
                    aes.Key = key;
                    return cache[CacheKey] + AnswerKey[0];
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void ZeroIvCopiedIntoTheOutput_IsStillReported()
    {
        // IV baska bir cagriya girdi olarak gecmek onu "doldurulmus" yapmaz:
        // kaynak tampon okunur, yazilmaz.
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static byte[] Encrypt(Aes aes, byte[] data)
                {
                    var iv = new byte[16];
                    aes.IV = iv;

                    var output = new byte[iv.Length + data.Length];
                    Buffer.BlockCopy(iv, 0, output, 0, iv.Length);
                    return output;
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "var iv = new byte[16];"), finding.Line);
    }

    [Fact]
    public void CompleteAesGcmImplementation_IsNotReported()
    {
        // Temiz dosya gerilemesi: nonce/tag framing, span dilimleme ve tampon
        // kopyalama hicbir kuralda bulgu uretmemeli.
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class AuthenticatedCipher
            {
                private const int NonceSize = 12;
                private const int TagSize = 16;

                public static byte[] Encrypt(byte[] key, byte[] plaintext, byte[] associatedData)
                {
                    var nonce = RandomNumberGenerator.GetBytes(NonceSize);
                    var cipherText = new byte[plaintext.Length];
                    var tag = new byte[TagSize];

                    using var aes = new AesGcm(key, TagSize);
                    aes.Encrypt(nonce, plaintext, cipherText, tag, associatedData);

                    var payload = new byte[nonce.Length + cipherText.Length + tag.Length];
                    Buffer.BlockCopy(nonce, 0, payload, 0, nonce.Length);
                    Buffer.BlockCopy(cipherText, 0, payload, nonce.Length, cipherText.Length);
                    Buffer.BlockCopy(tag, 0, payload, nonce.Length + cipherText.Length, tag.Length);
                    return payload;
                }

                public static byte[] Decrypt(byte[] key, byte[] payload, byte[] associatedData)
                {
                    var nonce = payload.AsSpan(0, NonceSize);
                    var tag = payload.AsSpan(payload.Length - TagSize, TagSize);
                    var cipherText = payload.AsSpan(NonceSize, payload.Length - NonceSize - TagSize);
                    var plaintext = new byte[cipherText.Length];

                    using var aes = new AesGcm(key, TagSize);
                    aes.Decrypt(nonce, cipherText, tag, plaintext, associatedData);
                    return plaintext;
                }
            }
            """;

        Assert.Empty(TestScan.Run(source));
    }

    [Theory]
    // Nonce'u dolduran butun bicimler: hicbiri "tumu sifir" sayilmamali.
    [InlineData("RandomNumberGenerator.Fill(nonce);")]
    [InlineData("RandomNumberGenerator.Fill(nonce.AsSpan());")]
    [InlineData("RandomNumberGenerator.Fill(nonce.AsSpan(0, nonce.Length));")]
    [InlineData("using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(nonce); }")]
    [InlineData("nonce = RandomNumberGenerator.GetBytes(12);")]
    [InlineData("FillNonce(nonce);")]
    [InlineData("payload.AsSpan(0, 12).CopyTo(nonce);")]
    [InlineData("Buffer.BlockCopy(payload, 0, nonce, 0, 12);")]
    [InlineData("Array.Copy(payload, 0, nonce, 0, 12);")]
    [InlineData("payload.AsSpan(0, 12).CopyTo(nonce.AsSpan());")]
    [InlineData("Array.Fill(nonce, (byte)payload.Length);")]
    public void FilledNonce_IsNotReported(string fill)
    {
        var source = $$"""
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                public static byte[] Encrypt(byte[] key, byte[] payload)
                {
                    var nonce = new byte[12];
                    {{fill}}

                    var cipherText = new byte[payload.Length];
                    var tag = new byte[16];
                    using var aes = new AesGcm(key, 16);
                    aes.Encrypt(nonce, payload, cipherText, tag);
                    return cipherText;
                }

                private static void FillNonce(byte[] buffer) => RandomNumberGenerator.Fill(buffer);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Theory]
    [InlineData("var view = nonce.AsSpan(); RandomNumberGenerator.Fill(view);")]
    [InlineData("Span<byte> view = nonce; RandomNumberGenerator.Fill(view);")]
    [InlineData("Rng.GetNonZeroBytes(nonce);")]
    [InlineData("System.Buffers.Binary.BinaryPrimitives.WriteInt64LittleEndian(nonce, DateTime.UtcNow.Ticks);")]
    [InlineData("for (var i = 0; i < nonce.Length; i++) { nonce[i]++; }")]
    [InlineData("nonce = payload[..12];")]
    [InlineData("payload.CopyTo(nonce, 0);")]
    [InlineData("using var rng = RandomNumberGenerator.Create(); rng.GetBytes(nonce, 0, 12);")]
    [InlineData("Rng.GetBytes(nonce);")]
    [InlineData("nonce.AsSpan().Clear(); RandomNumberGenerator.Fill(nonce);")]
    [InlineData("nonce.FillRandom();")]
    [InlineData("nonce.AsSpan().Fill(7);")]
    [InlineData("Rng.GetBytes(nonce.AsSpan());")]
    public void FilledNonce_IsNotReported_MoreShapes(string fill)
    {
        var source = $$"""
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public static class Cipher
            {
                private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

                public static byte[] Encrypt(byte[] key, byte[] payload)
                {
                    var nonce = new byte[12];
                    {{fill}}

                    var cipherText = new byte[payload.Length];
                    var tag = new byte[16];
                    using var aes = new AesGcm(key, 16);
                    aes.Encrypt(nonce, payload, cipherText, tag);
                    return cipherText;
                }
            }

            internal static class BufferExtensions
            {
                public static void FillRandom(this byte[] buffer) => RandomNumberGenerator.Fill(buffer);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void PropertyAssignedInAnObjectInitializer_IsNotReported()
    {
        // Baslangic degeri bos bir yer tutucu; gercek deger nesne baslaticida
        // atandigi icin izlenmeli (atama, ozelligi tanimlayan tipin disinda).
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public sealed class Envelope
            {
                public byte[] Nonce { get; set; } = Array.Empty<byte>();
                public byte[] CipherText { get; set; } = Array.Empty<byte>();
            }

            public static class Cipher
            {
                public static Envelope Encrypt(byte[] key, byte[] plaintext)
                {
                    var envelope = new Envelope { Nonce = RandomNumberGenerator.GetBytes(12) };
                    var cipherText = new byte[plaintext.Length];
                    var tag = new byte[16];

                    using var aes = new AesGcm(key, 16);
                    aes.Encrypt(envelope.Nonce, plaintext, cipherText, tag);

                    envelope.CipherText = cipherText;
                    return envelope;
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void EmptyPlaceholderValues_AreNotReported()
    {
        // string.Empty / Array.Empty<byte>() / "" anahtar olarak kullanilamaz:
        // atanmayi bekleyen yer tutuculardir.
        const string source = """
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public sealed class Credentials
            {
                public string Password { get; set; } = string.Empty;
                public byte[] Key { get; set; } = Array.Empty<byte>();
                private static readonly byte[] Salt = new byte[0];

                public byte[] Derive() => Rfc2898DeriveBytes.Pbkdf2(Password, Salt, 100000, HashAlgorithmName.SHA256, 32);
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void KeyConcatenatedWithALowEntropyValue_IsReported()
    {
        // Degisken parca yalnizca bir sayi: anahtari tahmin edilemez yapmiyor.
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                private const string KeyPrefix = "tenant-key-";

                public static void Configure(Aes aes, int tenantId)
                {
                    aes.Key = Encoding.UTF8.GetBytes(KeyPrefix + tenantId);
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "aes.Key = Encoding.UTF8.GetBytes(KeyPrefix + tenantId);"), finding.Line);
    }

    [Fact]
    public void InterpolatedKeyWithACounter_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes, int counter)
                {
                    aes.Key = Encoding.UTF8.GetBytes($"service-key-{counter}");
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "aes.Key = Encoding.UTF8.GetBytes($\"service-key-{counter}\");"), finding.Line);
    }

    [Fact]
    public void KeyConcatenatedWithAnExternalSecret_IsNotReported()
    {
        // Degisken parca disaridan geliyor ve entropi tasiyor: anahtar gomulu degil.
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                private const string KeyPrefix = "tenant-key-";

                public static void Configure(Aes aes, string tenantSecret)
                {
                    aes.Key = Encoding.UTF8.GetBytes(KeyPrefix + tenantSecret);
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void KeyBuiltOnlyFromNumbers_IsNotReported()
    {
        // Hicbir parca koda gomulu degil: bu baska bir sorun (dusuk entropi),
        // CRY003'un konusu degil.
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes, int tenantId, long timestamp)
                {
                    aes.Key = Encoding.UTF8.GetBytes(tenantId.ToString() + timestamp.ToString());
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void KeyBuiltWithStringFormat_IsReported()
    {
        // string.Format("key-{0}", id) ile "key-" + id ayni desen: bicim metni
        // koda gomulu parca, id ise entropi katmayan bir sayi.
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes, int tenantId)
                {
                    aes.Key = Encoding.UTF8.GetBytes(string.Format("tenant-key-{0}", tenantId));
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(
            TestScan.LineOf(source, "string.Format(\"tenant-key-{0}\", tenantId)"),
            finding.Line);
    }

    [Fact]
    public void KeyDerivedByHashingAnEmbeddedValue_IsReported()
    {
        // Ozet alma degeri gizlemez: sabit girdinin ozeti de sabittir.
        // Zincir: aes.Key <- SHA256.HashData <- Enc.UTF8.GetBytes <- sabit
        // birlestirme (alias ile yazilmis Encoding, const parcalar, tenant.Length
        // ise entropi katmayan bir sayi).
        const string source = """
            using System.Security.Cryptography;
            using Enc = System.Text.Encoding;

            namespace Sample;

            public static class Cipher
            {
                private const string Prefix = "cryptoscan";
                private const string Suffix = "master-key";

                public static void Configure(Aes aes, string tenant)
                {
                    aes.Key = SHA256.HashData(Enc.UTF8.GetBytes(Prefix + "-" + Suffix + tenant.Length));
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "aes.Key = SHA256.HashData("), finding.Line);
    }

    [Fact]
    public void KeyDerivedByHashingAnExternalValue_IsNotReported()
    {
        // Ayni zincir, girdi disaridan: ozet de gizli kalir.
        const string source = """
            using System.Security.Cryptography;
            using Enc = System.Text.Encoding;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes, string tenantSecret)
                {
                    aes.Key = SHA256.HashData(Enc.UTF8.GetBytes(tenantSecret));
                }
            }
            """;

        Assert.Empty(TestScan.RunRule("CRY003", source));
    }

    [Fact]
    public void KeyHashedFromAnInstanceHashAlgorithm_IsReported()
    {
        const string source = """
            using System.Security.Cryptography;
            using System.Text;

            namespace Sample;

            public static class Cipher
            {
                public static void Configure(Aes aes)
                {
                    using var sha = SHA512.Create();
                    aes.Key = sha.ComputeHash(Encoding.UTF8.GetBytes("hardcoded-master-secret"));
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "aes.Key = sha.ComputeHash("), finding.Line);
    }

    [Fact]
    public void FieldAllocatedInTheConstructorAndNeverFilled_IsReported()
    {
        // _iv ctor'da ayriliyor ve hic doldurulmuyor: tumu sifir IV.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public sealed class QueueCipher
            {
                private readonly byte[] _key;
                private readonly byte[] _iv;

                public QueueCipher(byte[] key)
                {
                    _key = key;
                    _iv = new byte[16];
                }

                public ICryptoTransform CreateEncryptor()
                {
                    using var aes = Aes.Create();
                    aes.Key = _key;
                    aes.IV = _iv;
                    return aes.CreateEncryptor();
                }
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "_iv = new byte[16];"), finding.Line);
    }

    [Theory]
    // ctor'da ayrilip doldurulmayan alanin cesitli bicimleri: hepsi bildirilmeli.
    [InlineData("_iv = new byte[16];", "")]
    [InlineData("this._iv = new byte[16];", "")]
    [InlineData("_iv = new byte[BlockSizeBytes];", "")]
    // tampon yalnizca okuyan bir kendi metoduna geciyor: doldurulmus sayilmamali
    [InlineData("_iv = new byte[16];", "Audit(_iv);")]
    public void IvAllocatedInTheConstructor_IsReported(string allocation, string extra)
    {
        var source = $$"""
            using System;
            using System.Security.Cryptography;

            namespace Sample;

            public sealed class QueueCipher
            {
                private const int BlockSizeBytes = 16;

                private readonly byte[] _key;
                private readonly byte[] _iv;

                public QueueCipher(byte[] key)
                {
                    _key = key;
                    {{allocation}}
                    {{extra}}
                }

                public ICryptoTransform CreateEncryptor()
                {
                    using var aes = Aes.Create();
                    return aes.CreateEncryptor(_key, _iv);
                }

                private static void Audit(byte[] iv) => Console.WriteLine(Convert.ToHexString(iv));
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, allocation), finding.Line);
    }

    [Fact]
    public void IvFieldAllocatedWithNoCryptoSink_IsReported()
    {
        // Alan bu dosyada bir kripto API'sine baglanmiyor; yine de tumu sifir IV.
        const string source = """
            using System.Security.Cryptography;

            namespace Sample;

            public sealed class IvHolder
            {
                private readonly byte[] _iv;

                public IvHolder() => _iv = new byte[16];

                public byte[] Current => _iv;

                public HashAlgorithm Hasher() => SHA256.Create();
            }
            """;

        var finding = TestScan.Single("CRY003", source);

        Assert.Equal(TestScan.LineOf(source, "public IvHolder() => _iv = new byte[16];"), finding.Line);
    }
}
