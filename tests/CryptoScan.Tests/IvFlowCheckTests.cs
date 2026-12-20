using CryptoScan.Core.Llm.Fix;
using CryptoScan.Core.Scanning;
using Microsoft.CodeAnalysis.CSharp;

namespace CryptoScan.Tests;

/// <summary>M5 ilk sürüm (K-38): düzeltme önerisinde IV veri akışı.</summary>
public class IvFlowCheckTests
{
    private static string? Check(string member)
        => IvFlowCheck.Check(SyntaxFactory.ParseMemberDeclaration(member)!);

    [Theory]
    [InlineData("""
        byte[] Seal(Aes aes, byte[] data)
        {
            var iv = RandomNumberGenerator.GetBytes(16);
            var body = aes.EncryptCbc(data, iv);
            var output = new byte[iv.Length + body.Length];
            Buffer.BlockCopy(iv, 0, output, 0, iv.Length);
            Buffer.BlockCopy(body, 0, output, iv.Length, body.Length);
            return output;
        }
        """)]
    [InlineData("""
        byte[] Seal(Aes aes, byte[] data, out byte[] iv)
        {
            iv = new byte[16];
            RandomNumberGenerator.Fill(iv);
            return aes.EncryptCbc(data, iv);
        }
        """)]
    [InlineData("""
        (byte[] Iv, byte[] Body) Seal(Aes aes, byte[] data)
        {
            aes.GenerateIV();
            using var enc = aes.CreateEncryptor();
            return (aes.IV, enc.TransformFinalBlock(data, 0, data.Length));
        }
        """)]
    [InlineData("""
        byte[] Open(Aes aes, byte[] payload)
        {
            var iv = payload.AsSpan(0, 16).ToArray();
            return aes.DecryptCbc(payload.AsSpan(16), iv);
        }
        """)]
    [InlineData("""
        byte[] Seal(Aes aes, byte[] data, byte[] iv) => aes.EncryptCbc(data, iv);
        """)]
    [InlineData("""
        byte[] Hash(byte[] data) => SHA256.HashData(data);
        """)]
    public void CorrectIvHandling_Passes(string member) => Assert.Null(Check(member));

    [Theory]
    [InlineData("""
        byte[] Seal(Aes aes, byte[] data)
        {
            var iv = RandomNumberGenerator.GetBytes(16);
            return aes.EncryptCbc(data, iv);
        }
        """, "çıktıya yazılmıyor")]
    [InlineData("""
        byte[] Seal(SymmetricAlgorithm alg, byte[] data)
        {
            alg.GenerateIV();
            using var enc = alg.CreateEncryptor();
            return enc.TransformFinalBlock(data, 0, data.Length);
        }
        """, "çıktıya yazılmıyor")]
    [InlineData("""
        byte[] Open(Aes aes, byte[] payload)
        {
            var iv = new byte[16];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(iv);
            aes.IV = iv;
            using var dec = aes.CreateDecryptor();
            return dec.TransformFinalBlock(payload, 0, payload.Length);
        }
        """, "çözmede")]
    [InlineData("""
        byte[] Seal(Aes aes, byte[] data)
        {
            aes.IV = Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("APP_IV") ?? throw new InvalidOperationException());
            using var enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(data, 0, data.Length);
        }
        """, "sabit")]
    public void BrokenIvHandling_IsReported(string member, string expected)
        => Assert.Contains(expected, Check(member));

    [Fact]
    public void Verifier_RejectsAnEcbFixThatLosesTheIv()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Vault
            {
                public static byte[] Seal(byte[] key, byte[] data)
                {
                    using var aes = Aes.Create();
                    aes.Key = key;
                    return aes.EncryptEcb(data, PaddingMode.PKCS7);
                }
            }
            """;
        var verifier = new FixVerifier(new[] { new SourceFile("Vault.cs", source) });
        var finding = verifier.Baseline.Findings.Single(f => f.RuleId == "CRY002");
        var target = FixSuggester.Target(CSharpSyntaxTree.ParseText(source, path: "Vault.cs"), finding)!;

        var lossy = """
            public static byte[] Seal(byte[] key, byte[] data)
            {
                using var aes = Aes.Create();
                aes.Key = key;
                var iv = RandomNumberGenerator.GetBytes(16);
                return aes.EncryptCbc(data, iv, PaddingMode.PKCS7);
            }
            """;
        var result = verifier.Verify(target, new FixProposal("x", lossy));
        Assert.Equal(FixStatus.IvMisuse, result.Status);

        var kept = """
            public static byte[] Seal(byte[] key, byte[] data)
            {
                using var aes = Aes.Create();
                aes.Key = key;
                var iv = RandomNumberGenerator.GetBytes(16);
                var body = aes.EncryptCbc(data, iv, PaddingMode.PKCS7);
                var output = new byte[iv.Length + body.Length];
                iv.CopyTo(output, 0);
                body.CopyTo(output, iv.Length);
                return output;
            }
            """;
        Assert.Equal(FixStatus.Fixed, verifier.Verify(target, new FixProposal("x", kept)).Status);
    }
}
