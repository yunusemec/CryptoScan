using System.Collections.Immutable;
using CryptoScan.Core.Scanning;
using CryptoScan.Evaluate;

namespace CryptoScan.Tests;

/// <summary>
/// Değerlendirme aracının testleri: etiket okuma ve skor hesabı.
/// Ölçümün geçerliliği bu iki parçaya bağlı olduğu için ayrıca test edilir.
/// </summary>
public class EvaluationTests
{
    [Fact]
    public void Parse_LabelPointsToTheLineBelow()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static void Configure(Aes aes)
                {
                    // EXPECT: CRY002
                    aes.Mode = CipherMode.ECB;
                }
            }
            """;

        var expectations = LabelParser.Parse("Sample.cs", source);

        var label = Assert.Single(expectations.Labels);
        Assert.Equal("CRY002", label.RuleId);
        Assert.Equal(TestScan.LineOf(source, "aes.Mode = CipherMode.ECB;"), label.Line);
        Assert.False(expectations.DeclaredClean);
        Assert.Empty(expectations.Problems);
    }

    [Fact]
    public void Parse_StackedLabels_ShareTheSameTargetLine()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                // EXPECT: CRY002
                // EXPECT: CRY003
                public static void Configure(Aes aes) => aes.Mode = CipherMode.ECB;
            }
            """;

        var expectations = LabelParser.Parse("Sample.cs", source);
        var targetLine = TestScan.LineOf(source, "public static void Configure");

        Assert.Equal(2, expectations.Labels.Count);
        Assert.All(expectations.Labels, label => Assert.Equal(targetLine, label.Line));
        Assert.Equal(new[] { "CRY002", "CRY003" }, expectations.Labels.Select(label => label.RuleId).ToArray());
    }

    [Fact]
    public void Parse_NoneLabel_MarksTheFileClean()
    {
        const string source = """
            // EXPECT: NONE
            public static class Sample
            {
                public static int Value => 42;
            }
            """;

        var expectations = LabelParser.Parse("Sample.cs", source);

        Assert.True(expectations.DeclaredClean);
        Assert.Empty(expectations.Labels);
        Assert.Empty(expectations.Problems);
    }

    [Fact]
    public void Parse_NoneLabelNotOnFirstLine_IsReportedAsAProblem()
    {
        const string source = """
            using System;
            // EXPECT: NONE
            public static class Sample;
            """;

        var expectations = LabelParser.Parse("Sample.cs", source);

        Assert.True(expectations.DeclaredClean);
        Assert.Single(expectations.Problems);
    }

    [Fact]
    public void Parse_CleanFileWithViolationLabel_IsReportedAsAProblem()
    {
        const string source = """
            // EXPECT: NONE
            using System.Security.Cryptography;

            public static class Sample
            {
                // EXPECT: CRY002
                public static void Configure(Aes aes) => aes.Mode = CipherMode.ECB;
            }
            """;

        var expectations = LabelParser.Parse("Sample.cs", source);

        Assert.True(expectations.DeclaredClean);
        Assert.Single(expectations.Labels);
        Assert.Contains(expectations.Problems, problem => problem.Contains("NONE", StringComparison.Ordinal));
    }

    [Fact]
    public void Parse_IgnoresTextThatOnlyMentionsExpect()
    {
        const string source = """
            // Burada EXPECT: CRY002 yazmiyor, aciklama var.
            public static class Sample
            {
                public const string Note = "// EXPECT: CRY002";
            }
            """;

        var expectations = LabelParser.Parse("Sample.cs", source);

        Assert.Empty(expectations.Labels);
        Assert.False(expectations.DeclaredClean);
    }

    [Fact]
    public void Evaluate_MatchOnSameFileRuleAndLine_CountsAsTruePositive()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                public static void Configure(Aes aes)
                {
                    // EXPECT: CRY002
                    aes.Mode = CipherMode.ECB;
                }
            }
            """;

        var report = Evaluate(("Sample.cs", source));
        var score = Assert.Single(report.Scores);

        Assert.Equal("CRY002", score.RuleId);
        Assert.Equal(1, score.TruePositives);
        Assert.Equal(0, score.FalsePositives);
        Assert.Equal(0, score.FalseNegatives);
        Assert.Equal(1.0, score.Precision);
        Assert.Equal(1.0, score.Recall);
        Assert.Equal(1.0, score.F1);
    }

    [Fact]
    public void Evaluate_FindingOnACleanFile_IsAFalsePositive()
    {
        const string source = """
            // EXPECT: NONE
            using System.Security.Cryptography;

            public static class Sample
            {
                public static void Configure(Aes aes) => aes.Mode = CipherMode.ECB;
            }
            """;

        var report = Evaluate(("Sample.cs", source));
        var score = Assert.Single(report.Scores);

        Assert.Equal(0, score.TruePositives);
        Assert.Equal(1, score.FalsePositives);
        Assert.Equal(0, score.FalseNegatives);
        Assert.Equal(0.0, score.Precision);
        Assert.Null(score.Recall);
        Assert.Contains(score.FalsePositiveDetails, detail => detail.Contains("temiz", StringComparison.Ordinal));
    }

    [Fact]
    public void Evaluate_LabelWithoutFinding_IsAFalseNegative()
    {
        // Etiket kodun bir satir uzerinde: ayni satir sarti saglanmiyor.
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                // EXPECT: CRY002
                private static readonly string Note = "ECB";

                public static void Configure(Aes aes) => aes.Mode = CipherMode.ECB;
            }
            """;

        var report = Evaluate(("Sample.cs", source));
        var score = Assert.Single(report.Scores);

        Assert.Equal(0, score.TruePositives);
        Assert.Equal(1, score.FalseNegatives);
        Assert.Equal(1, score.FalsePositives);
        Assert.Contains(score.FalseNegativeDetails, detail => detail.Contains("bulgu yok", StringComparison.Ordinal));
    }

    [Fact]
    public void Evaluate_LabelsOfUnmeasuredRules_AreCountedSeparately()
    {
        const string source = """
            using System.Security.Cryptography;

            public static class Sample
            {
                // EXPECT: CRY001
                public static byte[] Hash(byte[] data) => MD5.HashData(data);
            }
            """;

        var report = Evaluate(("Sample.cs", source));
        var score = Assert.Single(report.Scores);

        Assert.Equal("CRY002", score.RuleId);
        Assert.Equal(0, score.Expected);
        Assert.Equal(0, score.Reported);
        Assert.Equal(1, report.UnmeasuredLabelCounts["CRY001"]);
        Assert.Equal(1, report.LabelCount);
    }

    [Fact]
    public void Evaluate_CountsFilesAndLabels()
    {
        var report = Evaluate(
            ("Clean.cs", "// EXPECT: NONE\npublic static class A { }\n"),
            ("Dirty.cs", """
                using System.Security.Cryptography;

                public static class B
                {
                    // EXPECT: CRY002
                    public static void Configure(Aes aes) => aes.Mode = CipherMode.ECB;
                }
                """));

        Assert.Equal(2, report.FileCount);
        Assert.Equal(1, report.CleanFileCount);
        Assert.Equal(1, report.LabelCount);
        Assert.Equal(1, report.Total.TruePositives);
        Assert.Empty(report.CorpusProblems);
    }

    private static EvaluationReport Evaluate(params (string Path, string Source)[] files)
    {
        var sources = files.Select(file => new SourceFile(file.Path, file.Source)).ToArray();
        var expectations = sources
            .Select(source => LabelParser.Parse(source.DisplayPath, source.Text))
            .ToArray();

        // Bu testler puanlama mantigini olcuyor; tek kural (CRY002) ile calistirmak
        // kural kumesi buyudukce testleri kirilgan olmaktan cikariyor.
        var scanResult = new CryptoScanner().ScanSources(sources, new ScanRequest
        {
            RootPath = ".",
            RuleIds = ImmutableArray.Create("CRY002"),
        });

        return Scorer.Evaluate(expectations, scanResult, scanResult.RuleIds);
    }

    [Fact]
    public void Manifest_ReadsViolationsAndCleanFiles()
    {
        const string manifest = "file,rule,line\nA/One.cs,CRY002,12\nA/One.cs,cry004,30\nB/Two.cs,NONE,\n";

        var expectations = LabelParser.ParseManifest(manifest, new[] { "A/One.cs", "B/Two.cs" });

        var one = expectations.Single(file => file.File == "A/One.cs");
        Assert.Equal(new[] { ("CRY002", 12), ("CRY004", 30) }, one.Labels.Select(label => (label.RuleId, label.Line)));
        Assert.False(one.DeclaredClean);
        Assert.True(expectations.Single(file => file.File == "B/Two.cs").DeclaredClean);
        Assert.All(expectations, file => Assert.Empty(file.Problems));
    }

    [Fact]
    public void Manifest_ReportsMissingUnknownAndMalformedEntries()
    {
        const string manifest = "file,rule,line\nA/One.cs,CRY002,x\nGhost.cs,NONE,\nC/Three.cs,CRY001,4,extra\n";

        var problems = LabelParser.ParseManifest(manifest, new[] { "A/One.cs", "B/Two.cs" })
            .SelectMany(file => file.Problems)
            .ToArray();

        Assert.Contains(problems, problem => problem.Contains("gecersiz satir"));
        Assert.Contains(problems, problem => problem.Contains("Ghost.cs diskte yok"));
        Assert.Contains(problems, problem => problem.Contains("uc alan"));
        Assert.Contains(problems, problem => problem.Contains("B/Two.cs: manifestte yok"));
    }

    [Fact]
    public void Manifest_RequiresHeader()
    {
        var problems = LabelParser.ParseManifest("A/One.cs,NONE,\n", new[] { "A/One.cs" })
            .SelectMany(file => file.Problems);

        Assert.Contains(problems, problem => problem.Contains("file,rule,line"));
    }
}
