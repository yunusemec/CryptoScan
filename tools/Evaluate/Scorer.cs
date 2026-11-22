using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Evaluate;

/// <summary>Bir eşleşme anahtarı: aynı dosya + aynı kural + aynı satır.</summary>
public readonly record struct MatchKey(string File, string RuleId, int Line)
{
    public override string ToString() => $"{File}:{Line} {RuleId}";
}

/// <summary>Tek bir kuralın corpus skoru.</summary>
public sealed record RuleScore(
    string RuleId,
    int TruePositives,
    int FalsePositives,
    int FalseNegatives,
    IReadOnlyList<string> FalsePositiveDetails,
    IReadOnlyList<string> FalseNegativeDetails)
{
    /// <summary>Beklenen etiket sayısı (TP + FN).</summary>
    public int Expected => TruePositives + FalseNegatives;

    /// <summary>Tarayıcının bildirdiği bulgu sayısı (TP + FP).</summary>
    public int Reported => TruePositives + FalsePositives;

    public double? Precision => Reported == 0 ? null : TruePositives / (double)Reported;

    public double? Recall => Expected == 0 ? null : TruePositives / (double)Expected;

    public double? F1
    {
        get
        {
            if (Precision is not { } precision || Recall is not { } recall)
            {
                return null;
            }

            return precision + recall == 0 ? 0 : 2 * precision * recall / (precision + recall);
        }
    }
}

/// <summary>Tüm değerlendirmenin sonucu.</summary>
public sealed record EvaluationReport(
    IReadOnlyList<RuleScore> Scores,
    RuleScore Total,
    IReadOnlyDictionary<string, int> UnmeasuredLabelCounts,
    IReadOnlyList<string> CorpusProblems,
    int FileCount,
    int CleanFileCount,
    int LabelCount);

/// <summary>Beklenen etiketlerle tarama bulgularını karşılaştırır.</summary>
public static class Scorer
{
    public static EvaluationReport Evaluate(
        IReadOnlyList<FileExpectations> expectations,
        ScanResult scanResult,
        IReadOnlyCollection<string> measuredRuleIds)
    {
        var expected = CountKeys(expectations
            .SelectMany(file => file.Labels)
            .Select(label => new MatchKey(label.File, label.RuleId, label.Line)));

        var actual = CountKeys(scanResult.Findings
            .Select(finding => new MatchKey(finding.File, finding.RuleId, finding.Line)));

        // Aynı satırda başka kuralın etiketi var mı: "doğru satır, yanlış kural" teşhisi için.
        var labelsByPosition = expectations
            .SelectMany(file => file.Labels)
            .GroupBy(label => (label.File, label.Line))
            .ToDictionary(
                group => group.Key,
                group => group.Select(label => label.RuleId).Distinct().OrderBy(id => id, StringComparer.Ordinal).ToArray());

        var cleanFiles = expectations
            .Where(file => file.DeclaredClean)
            .Select(file => file.File)
            .ToHashSet(StringComparer.Ordinal);

        var findingsByKey = scanResult.Findings
            .GroupBy(finding => new MatchKey(finding.File, finding.RuleId, finding.Line))
            .ToDictionary(group => group.Key, group => group.ToArray());

        var scores = new List<RuleScore>();

        foreach (var ruleId in measuredRuleIds.OrderBy(id => id, StringComparer.Ordinal))
        {
            scores.Add(ScoreRule(ruleId, expected, actual, findingsByKey, labelsByPosition, cleanFiles));
        }

        var total = new RuleScore(
            "TOPLAM",
            scores.Sum(score => score.TruePositives),
            scores.Sum(score => score.FalsePositives),
            scores.Sum(score => score.FalseNegatives),
            scores.SelectMany(score => score.FalsePositiveDetails).ToArray(),
            scores.SelectMany(score => score.FalseNegativeDetails).ToArray());

        var measured = measuredRuleIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var unmeasured = expectations
            .SelectMany(file => file.Labels)
            .Where(label => !measured.Contains(label.RuleId))
            .GroupBy(label => label.RuleId, StringComparer.Ordinal)
            .OrderBy(group => group.Key, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.Count(), StringComparer.Ordinal);

        return new EvaluationReport(
            scores,
            total,
            unmeasured,
            expectations.SelectMany(file => file.Problems).ToArray(),
            expectations.Count,
            cleanFiles.Count,
            expectations.Sum(file => file.Labels.Count));
    }

    private static RuleScore ScoreRule(
        string ruleId,
        IReadOnlyDictionary<MatchKey, int> expected,
        IReadOnlyDictionary<MatchKey, int> actual,
        IReadOnlyDictionary<MatchKey, Finding[]> findingsByKey,
        IReadOnlyDictionary<(string File, int Line), string[]> labelsByPosition,
        IReadOnlySet<string> cleanFiles)
    {
        var truePositives = 0;
        var falsePositives = 0;
        var falseNegatives = 0;
        var falsePositiveDetails = new List<string>();
        var falseNegativeDetails = new List<string>();

        var keys = expected.Keys
            .Concat(actual.Keys)
            .Where(key => string.Equals(key.RuleId, ruleId, StringComparison.OrdinalIgnoreCase))
            .Distinct()
            .OrderBy(key => key.File, StringComparer.Ordinal)
            .ThenBy(key => key.Line);

        foreach (var key in keys)
        {
            var expectedCount = expected.GetValueOrDefault(key);
            var actualCount = actual.GetValueOrDefault(key);

            truePositives += Math.Min(expectedCount, actualCount);

            var extraActual = actualCount - expectedCount;
            if (extraActual > 0)
            {
                falsePositives += extraActual;
                falsePositiveDetails.Add(DescribeFalsePositive(key, extraActual, findingsByKey, labelsByPosition, cleanFiles));
            }

            var missing = expectedCount - actualCount;
            if (missing > 0)
            {
                falseNegatives += missing;
                falseNegativeDetails.Add(DescribeFalseNegative(key, missing));
            }
        }

        return new RuleScore(
            ruleId,
            truePositives,
            falsePositives,
            falseNegatives,
            falsePositiveDetails,
            falseNegativeDetails);
    }

    private static string DescribeFalsePositive(
        MatchKey key,
        int count,
        IReadOnlyDictionary<MatchKey, Finding[]> findingsByKey,
        IReadOnlyDictionary<(string File, int Line), string[]> labelsByPosition,
        IReadOnlySet<string> cleanFiles)
    {
        var note = cleanFiles.Contains(key.File)
            ? "dosya temiz ilan edilmis"
            : labelsByPosition.TryGetValue((key.File, key.Line), out var rules)
                ? $"ayni satirdaki etiket(ler): {string.Join(", ", rules)}"
                : "bu satirda etiket yok";

        var finding = findingsByKey.TryGetValue(key, out var findings) && findings.Length > 0
            ? findings[0]
            : null;

        var algorithm = finding?.Algorithm ?? "-";
        var multiplier = count > 1 ? $" x{count}" : string.Empty;

        // Mesajin basi, kuralin hangi gerekcesiyle tetiklendigini gosterir:
        // yanlis pozitifi teshis etmek icin dosyaya bakmadan en guclu ipucu.
        var reason = finding is null ? string.Empty : $"  {Summarize(finding.Message)}";

        return $"{key.File}:{key.Line}{multiplier}  [{algorithm}]  ({note}){reason}";
    }

    /// <summary>Bulgu mesajinin ilk cumlesi (uzunsa kisaltilir).</summary>
    private static string Summarize(string message)
    {
        var end = message.IndexOf('.');
        var summary = end > 0 ? message[..(end + 1)] : message;
        return summary.Length <= 120 ? summary : summary[..117] + "...";
    }

    private static string DescribeFalseNegative(MatchKey key, int count)
    {
        var multiplier = count > 1 ? $" x{count}" : string.Empty;
        return $"{key.File}:{key.Line}{multiplier}  (etiket var, bulgu yok)";
    }

    private static Dictionary<MatchKey, int> CountKeys(IEnumerable<MatchKey> keys)
    {
        var counts = new Dictionary<MatchKey, int>();
        foreach (var key in keys)
        {
            counts[key] = counts.GetValueOrDefault(key) + 1;
        }

        return counts;
    }
}
