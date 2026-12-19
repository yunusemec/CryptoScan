using System.IO.Compression;
using System.Text;
using System.Text.Json;
using CryptoScan.Core.Llm;
using CryptoScan.Core.Model;
using CryptoScan.Core.Output;
using CryptoScan.Core.Scanning;
using CryptoScan.Web;

namespace CryptoScan.Tests;

[CollectionDefinition("calisma-klasoru", DisableParallelization = true)]
public sealed class WorkingDirectoryCollection;

/// <summary>Demo yüzeyleri (K-41): GitHub çıktısı ve web arayüzünün sunucu tarafı.</summary>
/// <remarks>CLI testi çalışma klasörünü değiştirdiği için koleksiyon paralel koşmaz.</remarks>
[Collection("calisma-klasoru")]
public class DemoSurfaceTests
{
    private const string Vulnerable = """
        using System;
        using System.Security.Cryptography;

        public static class Legacy
        {
            public static byte[] Digest(byte[] data)
            {
                using var md5 = MD5.Create();
                return md5.ComputeHash(data);
            }

            public static string Code()
            {
                var random = new Random();
                return random.Next(1000, 9999).ToString();
            }
        }
        """;

    private const string FixedDigest = """
        {"code_lines": ["public static byte[] Digest(byte[] data)", "{", "    return SHA256.HashData(data);", "}"], "why": "SHA-256"}
        """;

    // ---- GitHub çıktısı ----

    [Fact]
    public void Annotations_EscapeAndOrderBySeverity()
    {
        var findings = new[]
        {
            new Finding { RuleId = "CRY005", File = "a,b.cs", Line = 3, Column = 1, Severity = Severity.Medium, Message = "orta" },
            new Finding { RuleId = "CRY003", File = "x.cs", Line = 7, Column = 2, Severity = Severity.Critical, Message = "100% gömülü\nikinci" },
        };

        var lines = GitHubReportWriter.Annotations(findings, "src/").ToArray();

        Assert.Equal("::error file=src/x.cs,line=7,col=2,title=CryptoScan CRY003::100%25 gömülü%0Aikinci", lines[0]);
        Assert.StartsWith("::warning file=src/a%2Cb.cs,line=3", lines[1]);
    }

    [Fact]
    public void Summary_MentionsFilterAndEscapesPipes()
    {
        var result = new CryptoScanner().ScanSources(new[] { new SourceFile("L.cs", Vulnerable) });
        var reported = result.Findings.Select(f => f with { Message = "a | b" }).ToArray();

        var markdown = GitHubReportWriter.Summary(result, reported, "src/", filteredToChangedFiles: true, runUrl: "https://example.invalid/run");

        Assert.StartsWith(GitHubReportWriter.CommentMarker, markdown);
        Assert.Contains("değişen dosyalarda **1** bulgu", markdown);
        Assert.Contains("`src/L.cs:8`", markdown);
        Assert.Contains("a \\| b", markdown);
        Assert.Contains("(https://example.invalid/run)", markdown);
    }

    [Fact]
    public void Summary_NoFindings()
    {
        var result = new CryptoScanner().ScanSources(new[] { new SourceFile("S.cs", "public class S {}") });
        var markdown = GitHubReportWriter.Summary(result, result.Findings, string.Empty, filteredToChangedFiles: false);
        Assert.Contains("Kriptografik sorun bulunmadı.", markdown);
    }

    [Fact]
    public void Cli_GithubFormat_FiltersToChangedFiles()
    {
        var folder = Path.Combine(Path.GetTempPath(), $"cryptoscan-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(Path.Combine(folder, "app"));
        File.WriteAllText(Path.Combine(folder, "app", "Legacy.cs"), Vulnerable);
        File.WriteAllText(Path.Combine(folder, "app", "Other.cs"), Vulnerable.Replace("class Legacy", "class Other"));
        var list = Path.Combine(folder, "changed.txt");
        File.WriteAllText(list, "./app/Other.cs\n");
        var summary = Path.Combine(folder, "summary.md");

        var previous = Directory.GetCurrentDirectory();
        Directory.SetCurrentDirectory(folder);
        try
        {
            var output = new StringWriter();
            var code = CryptoScan.Cli.CommandLine.Run(
                new[] { "scan", "app", "--format", "github", "--only-files", list, "--summary-out", summary, "--fail-on-findings" },
                output,
                new StringWriter());

            var annotations = output.ToString().Split('\n').Where(line => line.StartsWith("::", StringComparison.Ordinal)).ToArray();
            Assert.Equal(1, code);
            Assert.Single(annotations);
            Assert.Contains("file=app/Other.cs,line=8", annotations[0]);
            Assert.Contains("(taramanın tamamında 2)", File.ReadAllText(summary));
        }
        finally
        {
            Directory.SetCurrentDirectory(previous);
            Directory.Delete(folder, recursive: true);
        }
    }

    // ---- Web girdisi ----

    [Theory]
    [InlineData("src\\Crypto\\A.cs", "src/Crypto/A.cs")]
    [InlineData("/etc/../../A.cs", "etc/A.cs")]
    [InlineData("C:\\work\\A.cs", "C/work/A.cs")]
    [InlineData("proj/bin/Debug/A.cs", null)]
    [InlineData("README.md", null)]
    [InlineData("", null)]
    public void CleanPath_IsRelativeAndSafe(string raw, string? expected)
        => Assert.Equal(expected, SourceInput.CleanPath(raw));

    [Fact]
    public void FromZip_ReadsOnlySourceFiles()
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            Write(archive, "proj/Legacy.cs", Vulnerable);
            Write(archive, "proj/obj/Generated.cs", "class G {}");
            Write(archive, "proj/readme.txt", "x");
        }

        var files = SourceInput.FromZip(Convert.ToBase64String(stream.ToArray()));

        Assert.Equal("proj/Legacy.cs", Assert.Single(files).DisplayPath);
    }

    [Fact]
    public void FromFiles_RejectsEmptyInput()
        => Assert.Throws<InputException>(() => SourceInput.FromFiles(new[] { new UploadedFile("a.txt", "x") }));

    // ---- Web analizi ----

    [Fact]
    public async Task Scan_ReturnsFindingsInventoryAndCbom()
    {
        var service = new AnalysisService(new WebSettings());

        var response = await service.ScanAsync(new ScanInput(new() { new UploadedFile("Legacy.cs", Vulnerable) }, null, false), CancellationToken.None);

        var finding = Assert.Single(response.Findings);
        Assert.Equal("CRY001", finding.RuleId);
        Assert.True(finding.Fixable);
        Assert.Equal("kural", finding.Source);
        Assert.Contains(response.Assets, asset => asset.Name.Contains("MD5", StringComparison.Ordinal));
        using var cbom = JsonDocument.Parse(response.CbomJson);
        Assert.Equal("1.6", cbom.RootElement.GetProperty("specVersion").GetString());
    }

    [Fact]
    public async Task Scan_Hybrid_AddsLlmFindingThatIsNotFixable()
    {
        var options = new LlmOptions();
        var service = new AnalysisService(
            new WebSettings { HybridOptions = options, FixOptions = options },
            _ => new FakeLlmClient(_ => """{"label":"security","reason":"doğrulama kodu"}"""));

        var response = await service.ScanAsync(new ScanInput(new() { new UploadedFile("Legacy.cs", Vulnerable) }, null, true), CancellationToken.None);

        var added = Assert.Single(response.Findings, f => f.RuleId == "CRY004");
        Assert.Equal("LLM", added.Source);
        Assert.False(added.Fixable);
        Assert.Contains(response.Decisions, decision => decision.Action == HybridAnalyzer.ActionAdded);
    }

    [Fact]
    public async Task Fix_VerifiesProposal()
    {
        var options = new LlmOptions();
        var service = new AnalysisService(new WebSettings { HybridOptions = options, FixOptions = options }, _ => new FakeLlmClient(_ => FixedDigest));
        var files = new List<UploadedFile> { new("Legacy.cs", Vulnerable) };
        var md5 = Assert.Single(TestScan.Run(Vulnerable, "Legacy.cs"));

        var response = await service.FixAsync(new FixInput(files, new FindingRef(md5.RuleId, md5.File, md5.Line, md5.Column)), CancellationToken.None);

        Assert.Equal("Fixed", response.Status);
        Assert.True(response.PassedChecks);
        Assert.Contains("SHA256.HashData", response.ProposedMember);
        Assert.Equal(6, response.MemberStartLine);
    }

    [Fact]
    public async Task Fix_UnknownFindingIsInputError()
    {
        var options = new LlmOptions();
        var service = new AnalysisService(new WebSettings { HybridOptions = options, FixOptions = options }, _ => new FakeLlmClient(_ => FixedDigest));

        await Assert.ThrowsAsync<InputException>(() => service.FixAsync(
            new FixInput(new() { new UploadedFile("Legacy.cs", Vulnerable) }, new FindingRef("CRY002", "Legacy.cs", 1, 1)),
            CancellationToken.None));
    }

    private static void Write(ZipArchive archive, string name, string text)
    {
        using var writer = new StreamWriter(archive.CreateEntry(name).Open(), Encoding.UTF8);
        writer.Write(text);
    }
}
