using System.Collections.Immutable;
using CryptoScan.Core.Llm;
using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Tests;

/// <summary>
/// M4 hibrit katmanı (K-33): aday üretimi, yanıt çözme, birleştirme ve önbellek.
/// Model çağrılmaz; sahte istemci kullanılır.
/// </summary>
public class LlmLayerTests
{
    private static readonly LlmOptions Options = new();

    private const string UnflaggedRandom = """
        using System;

        public sealed class InviteService
        {
            private readonly Random _random = new Random();

            // EXPECT: CRY004
            public string CreateCode() => _random.Next(100000, 999999).ToString();

            public void Send(string email)
            {
                var code = CreateCode();
                Console.WriteLine(email + code);
            }
        }
        """;

    private const string FlaggedRandom = """
        using System;
        using System.Security.Cryptography;

        public sealed class Crypto
        {
            public byte[] Encrypt(byte[] data)
            {
                var rnd = new Random();
                var key = new byte[16];
                rnd.NextBytes(key);
                using var aes = Aes.Create();
                aes.Key = key;
                return aes.EncryptCbc(data, new byte[16]);
            }
        }
        """;

    private const string Secrets = """
        using System.Security.Cryptography;
        using System.Text;

        public sealed class Settings
        {
            public const string EncryptionKey = "Zq8vL2mN4xR7tY1wB5kD9fH3";

            public byte[] Encrypt(byte[] data)
            {
                using var aes = Aes.Create();
                aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef");
                return aes.EncryptEcb(data, PaddingMode.PKCS7);
            }
        }
        """;

    private static ScanResult Scan(string source, LlmOptions? options = null, string path = "CRY004/Sample.cs")
        => new CryptoScanner().ScanSources(
            new[] { new SourceFile(path, source) },
            new ScanRequest { RootPath = ".", LlmCandidates = options ?? Options });

    [Fact]
    public void StrippedLines_RemovesCommentsAndKeepsLineNumbers()
    {
        var tree = Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree.ParseText(
            "// EXPECT: CRY004\nint a = 1; /* not */ int b = 2;\n/// <summary>doc</summary>\nint c = 3;");

        var lines = CandidateCollector.StrippedLines(tree.GetRoot());

        Assert.Equal(4, lines.Length);
        Assert.Equal(string.Empty, lines[0]);
        Assert.Equal("int a = 1;           int b = 2;", lines[1]);
        Assert.Equal(string.Empty, lines[2].Trim());
        Assert.Equal("int c = 3;", lines[3]);
    }

    [Fact]
    public void UnflaggedRandomCall_BecomesCry004Candidate()
    {
        var result = Scan(UnflaggedRandom);

        Assert.DoesNotContain(result.Findings, finding => finding.RuleId == "CRY004");
        var candidate = Assert.Single(result.LlmCandidates);
        Assert.Equal(LlmQuestion.WeakRandomPurpose, candidate.Question);
        Assert.Equal(TestScan.LineOf(UnflaggedRandom, "_random.Next("), candidate.Line);
        Assert.Contains($">> {candidate.Line,4} | ", candidate.Snippet);
        Assert.Contains("_random.Next(100000, 999999)", candidate.Subject);
    }

    [Fact]
    public void Snippet_LeaksNeitherLabelsNorPath()
    {
        var candidate = Assert.Single(Scan(UnflaggedRandom).LlmCandidates);
        var prompt = LlmPrompts.For(candidate);

        Assert.DoesNotContain("EXPECT", prompt.Prompt);
        Assert.DoesNotContain("CRY004", prompt.Prompt);
        Assert.DoesNotContain("Sample.cs", prompt.Prompt);
    }

    [Fact]
    public void Snippet_ShowsRandomFieldAndCallers()
    {
        var candidate = Assert.Single(Scan(UnflaggedRandom).LlmCandidates);

        Assert.Contains("private readonly Random _random", candidate.Snippet);
        Assert.Contains("var code = CreateCode();", candidate.Snippet);
        Assert.Contains("public sealed class InviteService", candidate.Snippet);
    }

    [Fact]
    public void Snippet_TruncatesVeryLongLines()
    {
        var data = new string('7', 5000);
        var source = "using System;\nclass C\n{\n    static readonly Random R = new Random();\n"
                     + $"    int M() {{ var d = \"{data}\"; return R.Next(); }}\n}}\n";

        var candidate = Assert.Single(Scan(source).LlmCandidates);

        Assert.All(candidate.Snippet.Split('\n'), line => Assert.True(line.Length < CandidateCollector.MaxLineLength + 20));
    }

    [Fact]
    public void RandomCallAlreadyFlagged_IsNotACandidate()
    {
        var result = Scan(FlaggedRandom);

        Assert.Contains(result.Findings, finding => finding.RuleId == "CRY004");
        Assert.DoesNotContain(result.LlmCandidates, candidate => candidate.Question == LlmQuestion.WeakRandomPurpose);
    }

    [Fact]
    public void Cry003Verification_DeclarationModeSkipsSinkFindings()
    {
        var declarationOnly = Scan(Secrets);
        var all = Scan(Secrets, Options with { VerifyCry003 = "all" });
        var off = Scan(Secrets, Options with { VerifyCry003 = "off" });

        var cry003 = declarationOnly.Findings.Where(finding => finding.RuleId == "CRY003").ToArray();
        Assert.Equal(2, cry003.Length);

        var verified = Assert.Single(declarationOnly.LlmCandidates);
        Assert.Equal(LlmQuestion.SecretVerification, verified.Question);
        Assert.Equal(TestScan.LineOf(Secrets, "EncryptionKey ="), verified.Line);

        Assert.Equal(2, all.LlmCandidates.Length);
        Assert.Empty(off.LlmCandidates);
    }

    [Fact]
    public void Cry003Verification_LiteralModeSkipsPredictableValues()
    {
        const string source = """
            using System.Security.Cryptography;

            public sealed class Frames
            {
                public const string EncryptionKey = "Zq8vL2mN4xR7tY1wB5kD9fH3";
                private static readonly byte[] FrameIv = new byte[16];
            }
            """;

        var literal = Scan(source);
        var declaration = Scan(source, Options with { VerifyCry003 = "declaration" });

        Assert.Equal(2, literal.Findings.Count(finding => finding.RuleId == "CRY003"));
        var verified = Assert.Single(literal.LlmCandidates);
        Assert.Equal(TestScan.LineOf(source, "EncryptionKey ="), verified.Line);
        Assert.Equal(2, declaration.LlmCandidates.Length);
    }

    [Fact]
    public void Candidates_DoNotChangeRuleFindings()
    {
        var plain = new CryptoScanner().ScanSources(new[] { new SourceFile("a.cs", Secrets) });
        var withLlm = Scan(Secrets, path: "a.cs");

        Assert.Empty(plain.LlmCandidates);
        Assert.Equal(plain.Findings, withLlm.Findings);
    }

    [Theory]
    [InlineData("""{"reason":"used as OTP","label":"security"}""", "security")]
    [InlineData("```json\n{\"reason\": \"x\", \"label\": \"NOT_SECURITY\"}\n```", "not_security")]
    [InlineData("""{"reason":"x","label":"maybe"}""", LlmVerdict.Unparseable)]
    [InlineData("no json here", LlmVerdict.Unparseable)]
    [InlineData("{broken", LlmVerdict.Unparseable)]
    [InlineData("", LlmVerdict.Unparseable)]
    public void Verdict_ParsesOnlyAllowedLabels(string raw, string expected)
        => Assert.Equal(expected, LlmVerdict.Parse(raw, LlmPrompts.RandomLabels).Label);

    [Fact]
    public async Task Hybrid_AddsRemovesOrKeepsByVerdict()
    {
        var randomScan = Scan(UnflaggedRandom);
        var secretScan = Scan(Secrets, Options with { VerifyCry003 = "all" });

        var yes = new FakeLlmClient(request => request.Prompt.Contains("System.Random")
            ? """{"reason":"invite code","label":"security"}"""
            : """{"reason":"a setting name","label":"not_secret"}""");
        var unsure = new FakeLlmClient(_ => """{"reason":"cannot tell","label":"unclear"}""");

        var added = await HybridAnalyzer.RunAsync(randomScan.Findings, randomScan.LlmCandidates, yes);
        var finding = Assert.Single(added.Findings, f => f.RuleId == "CRY004");
        Assert.Equal(randomScan.LlmCandidates[0].Line, finding.Line);
        Assert.Equal(1, added.Added);

        var removed = await HybridAnalyzer.RunAsync(secretScan.Findings, secretScan.LlmCandidates, yes);
        Assert.DoesNotContain(removed.Findings, f => f.RuleId == "CRY003");
        Assert.Equal(2, removed.Removed);

        var kept = await HybridAnalyzer.RunAsync(secretScan.Findings, secretScan.LlmCandidates, unsure);
        Assert.Equal(secretScan.Findings, kept.Findings);
        Assert.Equal(0, kept.Added + kept.Removed);
    }

    [Fact]
    public async Task Cache_AnswersRepeatedPromptsAndPersists()
    {
        var path = Path.Combine(Path.GetTempPath(), $"llm-cache-{Guid.NewGuid():N}.jsonl");
        try
        {
            var inner = new FakeLlmClient(_ => """{"reason":"r","label":"unclear"}""");
            var request = new LlmRequest("s", "p", "{}");

            var first = new CachingLlmClient(inner, path, "t=0");
            await first.CompleteAsync(request);
            await first.CompleteAsync(request);
            Assert.Equal((1, 1), (first.Misses, first.Hits));

            var reloaded = new CachingLlmClient(inner, path, "t=0");
            await reloaded.CompleteAsync(request);
            Assert.Equal((0, 1), (reloaded.Misses, reloaded.Hits));
            Assert.Single(inner.Requests);

            // Ayar değişirse anahtar değişir: eski yanıt kullanılmaz.
            var otherSettings = new CachingLlmClient(inner, path, "t=0.7");
            await otherSettings.CompleteAsync(request);
            Assert.Equal(1, otherSettings.Misses);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void OllamaBody_IsDeterministicAndSendsThinkOnlyWhenSet()
    {
        var request = new LlmRequest("sys", "prompt", """{"type":"object"}""");

        using var plain = new OllamaClient(Options);
        var body = plain.BuildBody(request);
        Assert.Equal(0d, body["options"]!["temperature"]!.GetValue<double>());
        Assert.Equal(20261206, body["options"]!["seed"]!.GetValue<int>());
        Assert.False(body.ContainsKey("think"));
        Assert.False(body["stream"]!.GetValue<bool>());

        using var thinking = new OllamaClient(Options with { Model = "qwen3:4b", Think = false });
        Assert.False(thinking.BuildBody(request)["think"]!.GetValue<bool>());
        Assert.True(body.ContainsKey("format"));
        Assert.False(body["options"]!.AsObject().ContainsKey("num_predict"));

        // Düzeltme önerisi (K-37): serbest metin, jeton sınırı var.
        var free = plain.BuildBody(new LlmRequest("sys", "prompt", string.Empty, MaxTokens: 512));
        Assert.False(free.ContainsKey("format"));
        Assert.Equal(512, free["options"]!["num_predict"]!.GetValue<int>());
    }

    [Fact]
    public void Options_RejectUnknownModeAndStalePrompt()
    {
        Assert.Throws<InvalidDataException>(() => (Options with { VerifyCry003 = "maybe" }).Validate());
        Assert.Throws<InvalidDataException>(() => (Options with { PromptVersion = "p0" }).Validate());
    }

    [Fact]
    public void Options_LoadRepositoryConfigs()
    {
        var root = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(root, "CryptoScan.sln")))
        {
            root = Path.GetDirectoryName(root)!;
        }

        foreach (var file in Directory.GetFiles(Path.Combine(root, "configs"), "llm-*.json"))
        {
            var options = LlmOptions.Load(file);
            Assert.Equal(0d, options.Temperature);
        }
    }
}
