using System.Collections.Immutable;
using System.Text.Json;
using CryptoScan.Core.Output;
using CryptoScan.Core.Rules;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Tests;

/// <summary>Tarayıcı motoru, dosya toplama ve JSON çıktısı testleri.</summary>
public class ScannerTests
{
    private const string EcbSource = """
        using System.Security.Cryptography;

        namespace Sample;

        public static class Cipher
        {
            public static void Configure(Aes aes) => aes.Mode = CipherMode.ECB;
        }
        """;

    [Fact]
    public void Scan_UsesPathsRelativeToRoot_WithForwardSlashes()
    {
        using var folder = new TemporaryFolder();
        folder.WriteFile("src/Crypto/Cipher.cs", EcbSource);

        var result = new CryptoScanner().Scan(new ScanRequest { RootPath = folder.Path });

        var finding = Assert.Single(result.Findings);
        Assert.Equal("src/Crypto/Cipher.cs", finding.File);
        Assert.Equal(1, result.FileCount);
    }

    [Fact]
    public void Scan_SkipsBuildOutputFolders()
    {
        using var folder = new TemporaryFolder();
        folder.WriteFile("Cipher.cs", EcbSource);
        folder.WriteFile("bin/Debug/Cipher.cs", EcbSource);
        folder.WriteFile("obj/Generated.cs", EcbSource);

        var result = new CryptoScanner().Scan(new ScanRequest { RootPath = folder.Path });

        Assert.Equal(1, result.FileCount);
        Assert.Equal("Cipher.cs", Assert.Single(result.Findings).File);
    }

    [Fact]
    public void Scan_AcceptsASingleFileAsRoot()
    {
        using var folder = new TemporaryFolder();
        var file = folder.WriteFile("Cipher.cs", EcbSource);

        var result = new CryptoScanner().Scan(new ScanRequest { RootPath = file });

        Assert.Equal(1, result.FileCount);
        Assert.Equal("Cipher.cs", Assert.Single(result.Findings).File);
    }

    [Fact]
    public void Scan_MissingRoot_Throws()
    {
        var scanner = new CryptoScanner();
        var missing = Path.Combine(Path.GetTempPath(), $"cryptoscan-yok-{Guid.NewGuid():N}");

        Assert.Throws<DirectoryNotFoundException>(
            () => scanner.Scan(new ScanRequest { RootPath = missing }));
    }

    [Fact]
    public void Scan_RuleFilter_SelectsOnlyTheRequestedRules()
    {
        var scanner = new CryptoScanner();
        var sources = new[] { new SourceFile("Cipher.cs", EcbSource) };

        var withRule = scanner.ScanSources(sources, new ScanRequest
        {
            RootPath = ".",
            RuleIds = ImmutableArray.Create("CRY002"),
        });

        var withOtherRule = scanner.ScanSources(sources, new ScanRequest
        {
            RootPath = ".",
            RuleIds = ImmutableArray.Create("CRY001"),
        });

        Assert.Single(withRule.Findings);
        Assert.Equal(new[] { "CRY002" }, withRule.RuleIds);

        // CRY001 calisti ama bu kaynakta kirik algoritma yok: bulgu da yok.
        Assert.Equal(new[] { "CRY001" }, withOtherRule.RuleIds);
        Assert.Empty(withOtherRule.Findings);
    }

    [Fact]
    public void Scan_ReportsColumnOfTheOffendingExpression()
    {
        var finding = Assert.Single(TestScan.Run(EcbSource));

        var line = EcbSource.Replace("\r\n", "\n").Split('\n')[finding.Line - 1];
        Assert.Equal("ECB", line.Substring(finding.Column - 1, 3));
    }

    [Fact]
    public void Scan_TargetCodeCompilesAgainstTheBcl()
    {
        // Referanslar eksik olsa kural da çalışmazdı: bu test erken uyarı veriyor.
        var result = new CryptoScanner().ScanSources(
            new[] { new SourceFile("Cipher.cs", EcbSource) },
            new ScanRequest { RootPath = ".", CollectCompilationDiagnostics = true });

        Assert.Empty(result.CompilationErrors);
        Assert.Empty(result.RuleErrors);
    }

    [Fact]
    public void RuleCatalog_ListsCry002AsImplemented()
    {
        Assert.Contains("CRY002", RuleCatalog.ImplementedRuleIds);
        Assert.Equal(5, RuleCatalog.PlannedRuleIds.Length);
        Assert.All(
            RuleCatalog.CreateDefaultRules(),
            rule => Assert.Contains(rule.RuleId, RuleCatalog.PlannedRuleIds));
    }

    [Fact]
    public void JsonOutput_ContainsFindingsAndSummary()
    {
        var result = new CryptoScanner().ScanSources(new[] { new SourceFile("Cipher.cs", EcbSource) });

        using var document = JsonDocument.Parse(FindingsJsonWriter.ToJson(result));
        var root = document.RootElement;

        Assert.Equal(FindingsJsonWriter.SchemaVersion, root.GetProperty("schema").GetString());
        Assert.Equal("cryptoscan", root.GetProperty("tool").GetProperty("name").GetString());
        Assert.Equal(1, root.GetProperty("summary").GetProperty("total").GetInt32());
        Assert.Equal(1, root.GetProperty("summary").GetProperty("byRule").GetProperty("CRY002").GetInt32());

        var finding = Assert.Single(root.GetProperty("findings").EnumerateArray().ToArray());
        Assert.Equal("CRY002", finding.GetProperty("ruleId").GetString());
        Assert.Equal("Cipher.cs", finding.GetProperty("file").GetString());
        Assert.Equal("High", finding.GetProperty("severity").GetString());
        Assert.Equal("AES-ECB", finding.GetProperty("algorithm").GetString());
        Assert.True(finding.GetProperty("line").GetInt32() > 0);
        Assert.True(finding.GetProperty("column").GetInt32() > 0);
    }

    [Fact]
    public void JsonOutput_IsWrittenToDisk()
    {
        using var folder = new TemporaryFolder();
        var target = Path.Combine(folder.Path, "out", "findings.json");

        var result = new CryptoScanner().ScanSources(new[] { new SourceFile("Cipher.cs", EcbSource) });
        FindingsJsonWriter.Write(result, target);

        Assert.True(File.Exists(target));
        using var document = JsonDocument.Parse(File.ReadAllText(target));
        Assert.Equal(1, document.RootElement.GetProperty("summary").GetProperty("total").GetInt32());
    }

    /// <summary>Test süresince yaşayan geçici klasör.</summary>
    private sealed class TemporaryFolder : IDisposable
    {
        public TemporaryFolder()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"cryptoscan-test-{Guid.NewGuid():N}");
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public string WriteFile(string relativePath, string content)
        {
            var full = System.IO.Path.Combine(Path, relativePath.Replace('/', System.IO.Path.DirectorySeparatorChar));
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(full)!);
            File.WriteAllText(full, content);
            return full;
        }

        public void Dispose()
        {
            try
            {
                Directory.Delete(Path, recursive: true);
            }
            catch (IOException)
            {
                // Geçici klasör silinemezse testi düşürmeye değmez.
            }
        }
    }
}
