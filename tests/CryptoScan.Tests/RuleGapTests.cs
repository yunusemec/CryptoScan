namespace CryptoScan.Tests;

/// <summary>
/// T-007: v3/v4 ölçümünden kalan kural açıkları. Örnekler corpus'a bakılmadan,
/// açığın genel tarifinden yazıldı (K-12).
/// </summary>
public class RuleGapTests
{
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
