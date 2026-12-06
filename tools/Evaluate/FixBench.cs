using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using CryptoScan.Core.Llm;
using CryptoScan.Core.Llm.Fix;
using CryptoScan.Core.Scanning;
using Microsoft.CodeAnalysis.CSharp;

namespace CryptoScan.Evaluate;

/// <summary>
/// M4(b), K-37: kuralların doğru bulduğu (etiketle eşleşen) her bulgu için düzeltme
/// önerisi ister ve <see cref="FixVerifier"/> ile sınar. Yanlış pozitifler sorulmaz:
/// olmayan bir sorunun "düzeltmesi" ölçülecek bir şey değildir.
/// </summary>
public static class FixBench
{
    public sealed record Row(FixTarget? Target, string File, string RuleId, int Line, FixVerification? Result, FixProposal? Proposal, double Seconds, string? Skip);

    public static async Task<IReadOnlyList<Row>> RunAsync(
        IReadOnlyList<SourceFile> sources,
        IReadOnlyCollection<FileExpectations> expectations,
        ILlmClient client,
        int? limit,
        TextWriter progress,
        CancellationToken cancellationToken = default)
    {
        var verifier = new FixVerifier(sources);
        var labels = expectations.SelectMany(file => file.Labels).Select(label => (label.File, label.RuleId, label.Line)).ToHashSet();
        var trees = sources.ToDictionary(source => source.DisplayPath, source => CSharpSyntaxTree.ParseText(source.Text, path: source.DisplayPath));

        var findings = verifier.Baseline.Findings
            .Where(finding => labels.Contains((finding.File, finding.RuleId, finding.Line)))
            .OrderBy(finding => finding.File, StringComparer.Ordinal).ThenBy(finding => finding.Line).ThenBy(finding => finding.RuleId, StringComparer.Ordinal)
            .ToArray();

        var rows = new List<Row>();
        var targets = new List<FixTarget>();
        foreach (var finding in findings)
        {
            var target = FixSuggester.Target(trees[finding.File], finding, cancellationToken);
            if (target is null)
            {
                var skip = FixSuggester.FixableRules.Contains(finding.RuleId) ? "uye yok ya da cok uzun" : "kural duzeltme kapsami disinda";
                rows.Add(new Row(null, finding.File, finding.RuleId, finding.Line, null, null, 0, skip));
            }
            else
            {
                targets.Add(target);
            }
        }

        var combined = FixSuggester.Combine(targets);
        if (limit is int max)
        {
            combined = combined.Take(max).ToArray();
        }

        foreach (var target in combined)
        {
            var finding = target.Finding;
            var watch = Stopwatch.StartNew();
            string? raw;
            try
            {
                raw = await client.CompleteAsync(FixSuggester.Request(target), cancellationToken);
            }
            catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or InvalidOperationException)
            {
                progress.WriteLine($"  LLM hatasi {finding.File}:{finding.Line}: {exception.Message}");
                raw = null;
            }

            var proposal = FixSuggester.Parse(raw);
            var result = verifier.Verify(target, proposal);
            watch.Stop();
            var ruleIds = string.Join('+', target.Findings.Select(f => f.RuleId).Distinct());
            rows.Add(new Row(target, finding.File, ruleIds, finding.Line, result, proposal, watch.Elapsed.TotalSeconds, null));

            var done = rows.Count(row => row.Target is not null);
            if (done % 5 == 0)
            {
                progress.WriteLine($"  duzeltme {done} / {combined.Count}");
            }
        }

        return rows;
    }

    public static void PrintSummary(IReadOnlyList<Row> rows, TextWriter output)
    {
        var statuses = Enum.GetValues<FixStatus>();
        output.WriteLine("Duzeltme onerisi (K-37): yalnizca dogru pozitif bulgular");
        var header = "Kural   Sorulan " + string.Concat(statuses.Select(status => status.ToString().PadLeft(14))) + "   Oran";
        output.WriteLine(header);
        output.WriteLine(new string('-', header.Length));

        foreach (var group in rows.Where(row => row.Result is not null).GroupBy(row => row.RuleId).OrderBy(group => group.Key, StringComparer.Ordinal))
        {
            output.WriteLine(Line(group.Key, group.ToArray(), statuses));
        }

        output.WriteLine(new string('-', header.Length));
        output.WriteLine(Line("Toplam", rows.Where(row => row.Result is not null).ToArray(), statuses));

        var skipped = rows.Where(row => row.Skip is not null).GroupBy(row => $"{row.RuleId}: {row.Skip}").Select(group => $"{group.Key} ({group.Count()})");
        output.WriteLine($"Sorulmayan: {string.Join("; ", skipped)}");
    }

    private static string Line(string name, IReadOnlyList<Row> rows, FixStatus[] statuses)
    {
        var fixedCount = rows.Count(row => row.Result!.Status == FixStatus.Fixed);
        var ratio = rows.Count == 0 ? "-" : (fixedCount / (double)rows.Count).ToString("F3", CultureInfo.InvariantCulture);
        return name.PadRight(8) + rows.Count.ToString(CultureInfo.InvariantCulture).PadLeft(7) + " "
            + string.Concat(statuses.Select(status => rows.Count(row => row.Result!.Status == status).ToString(CultureInfo.InvariantCulture).PadLeft(14)))
            + "   " + ratio;
    }

    public static void WriteLog(string path, IReadOnlyList<Row> rows)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var options = new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        using var writer = new StreamWriter(path, append: false, new UTF8Encoding(false));
        foreach (var row in rows)
        {
            writer.WriteLine(JsonSerializer.Serialize(new
            {
                file = row.File,
                ruleId = row.RuleId,
                line = row.Line,
                lines = row.Target?.Findings.Select(f => f.Line),
                status = row.Result?.Status.ToString(),
                detail = row.Result?.Detail,
                skip = row.Skip,
                seconds = Math.Round(row.Seconds, 2),
                explanation = row.Proposal?.Explanation,
                original = row.Target?.MemberText,
                proposed = row.Proposal?.Code,
            }, options));
        }
    }
}
