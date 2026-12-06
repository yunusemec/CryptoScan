using CryptoScan.Core.Llm.Fix;
using CryptoScan.Core.Scanning;
using Microsoft.CodeAnalysis.CSharp;

namespace CryptoScan.Tests;

/// <summary>M4(b) düzeltme önerisi (K-37): hedef üye, yanıt çözme ve doğrulama. Model çağrılmaz.</summary>
public class FixLayerTests
{
    private const string Source = """
        using System.Security.Cryptography;
        using System.Text;

        public sealed class Checksums
        {
            public byte[] Digest(string text)
            {
                using var md5 = MD5.Create();
                return md5.ComputeHash(Encoding.UTF8.GetBytes(text));
            }

            public RSA Signer() => RSA.Create(2048);
        }
        """;

    private static (FixVerifier Verifier, FixTarget Target) Prepare(string ruleId = "CRY001")
    {
        var sources = new[] { new SourceFile("Checksums.cs", Source) };
        var verifier = new FixVerifier(sources);
        var finding = verifier.Baseline.Findings.Single(f => f.RuleId == ruleId);
        var target = FixSuggester.Target(CSharpSyntaxTree.ParseText(Source, path: "Checksums.cs"), finding);
        return (verifier, target!);
    }

    [Fact]
    public void Target_IsTheEnclosingMember()
    {
        var (_, target) = Prepare();

        Assert.StartsWith("public byte[] Digest(string text)", target.MemberText);
        Assert.Equal("using var md5 = MD5.Create();", Assert.Single(target.ReportedLines));
        Assert.Equal(TestScan.LineOf(Source, "public byte[] Digest"), target.MemberStartLine);
        Assert.Contains("SHA256", FixSuggester.Request(target).Prompt);
    }

    [Fact]
    public void Target_SkipsPostQuantumFindings()
    {
        var verifier = new FixVerifier(new[] { new SourceFile("Checksums.cs", Source) });
        var finding = verifier.Baseline.Findings.Single(f => f.RuleId == "CRY005");

        Assert.Null(FixSuggester.Target(CSharpSyntaxTree.ParseText(Source, path: "Checksums.cs"), finding));
    }

    [Fact]
    public void Verify_AcceptsAWorkingFix()
    {
        var (verifier, target) = Prepare();
        var proposal = new FixProposal("SHA256", """
            public byte[] Digest(string text)
            {
                using var sha = SHA256.Create();
                return sha.ComputeHash(Encoding.UTF8.GetBytes(text));
            }
            """);

        var result = verifier.Verify(target, proposal);

        Assert.Equal(FixStatus.Fixed, result.Status);
        Assert.Contains("SHA256.Create()", result.NewSourceText);
        Assert.Contains("RSA.Create(2048)", result.NewSourceText);
    }

    [Theory]
    [InlineData("public byte[] Digest(string text) => Undefined.Call(text);", FixStatus.CompileError)]
    [InlineData("public byte[] Digest(string text) { using var m = MD5.Create(); return m.ComputeHash(Encoding.UTF8.GetBytes(text)); }", FixStatus.StillReported)]
    [InlineData("public byte[] Digest(string text) { using var a = Aes.Create(); a.Mode = CipherMode.ECB; return SHA256.HashData(Encoding.UTF8.GetBytes(text)); }", FixStatus.NewFinding)]
    [InlineData("this is { not code", FixStatus.NotAMember)]
    public void Verify_RejectsBrokenFixes(string code, FixStatus expected)
    {
        var (verifier, target) = Prepare();

        Assert.Equal(expected, verifier.Verify(target, new FixProposal("x", code)).Status);
    }

    [Fact]
    public void Verify_WithoutProposal()
    {
        var (verifier, target) = Prepare();

        Assert.Equal(FixStatus.NoProposal, verifier.Verify(target, null).Status);
    }

    [Fact]
    public void Combine_AsksOncePerMember_AndRequiresAllFindingsGone()
    {
        const string source = """
            using System.Security.Cryptography;
            using Weak = System.Security.Cryptography.SHA1;

            public static class Profiles
            {
                public static HashAlgorithm Create(bool fast)
                {
                    if (fast)
                    {
                        return MD5.Create();
                    }

                    return Weak.Create();
                }
            }
            """;
        var verifier = new FixVerifier(new[] { new SourceFile("Profiles.cs", source) });
        var tree = CSharpSyntaxTree.ParseText(source, path: "Profiles.cs");
        var targets = verifier.Baseline.Findings.Where(f => f.RuleId == "CRY001").Select(f => FixSuggester.Target(tree, f)!).ToArray();

        var target = Assert.Single(FixSuggester.Combine(targets));
        Assert.Equal(2, target.Findings.Count);
        Assert.Contains("using Weak = System.Security.Cryptography.SHA1;", FixSuggester.Request(target).Prompt);

        var half = "public static HashAlgorithm Create(bool fast) { if (fast) { return SHA256.Create(); } return Weak.Create(); }";
        Assert.Equal(FixStatus.StillReported, verifier.Verify(target, new FixProposal("x", half)).Status);

        var full = "public static HashAlgorithm Create(bool fast) { if (fast) { return SHA256.Create(); } return SHA512.Create(); }";
        Assert.Equal(FixStatus.Fixed, verifier.Verify(target, new FixProposal("x", full)).Status);
    }

    [Theory]
    [InlineData("```csharp\nint X => 1;\n```\nWhy: shorter", "int X => 1;", "shorter")]
    [InlineData("Here it is:\n```\nint X => 1;\n```", "int X => 1;", "")]
    [InlineData("int X => Y();", "int X => Y();", "")]
    [InlineData("{\"explanation\":\"e\",\"code\":\"int X => 1;\"}", "int X => 1;", "e")]
    [InlineData("{\"code_lines\":[\"int X\",\"    => 1;\"],\"why\":\"w\"}", "int X\n    => 1;", "w")]
    [InlineData("{\"code_lines\":[],\"why\":\"w\"}", null, null)]
    [InlineData("```csharp\n```", null, null)]
    [InlineData("nope", null, null)]
    public void Parse_ReadsTheFirstCodeBlock(string raw, string? code, string? explanation)
    {
        var proposal = FixSuggester.Parse(raw);

        Assert.Equal(code, proposal?.Code);
        Assert.Equal(explanation, proposal?.Explanation);
    }

    [Theory]
    [InlineData("void M()\n{\n    if (x)\n    {\n        Y();\n    }", "void M()\n{\n    if (x)\n    {\n        Y();\n    }\n}")]
    [InlineData("void M() { var s = \"{\"; }", "void M() { var s = \"{\"; }")]
    [InlineData("int X => 1;", "int X => 1;")]
    public void CloseUnbalanced_AddsOnlyMissingClosingBraces(string code, string expected)
        => Assert.Equal(expected, FixSuggester.CloseUnbalanced(code));

    [Fact]
    public void Request_AsksForCodeLinesWithATokenLimit()
    {
        var (_, target) = Prepare();
        var request = FixSuggester.Request(target);

        Assert.Contains("code_lines", request.ResponseSchema);
        Assert.InRange(request.MaxTokens!.Value, 384, 2048);
    }
}
