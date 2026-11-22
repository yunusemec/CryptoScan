using System.Text.Json;
using System.Text.Json.Serialization;
using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Core.Output;

/// <summary>Tarama sonucunu JSON olarak yazar (findings.json).</summary>
public static class FindingsJsonWriter
{
    /// <summary>Çıktı biçiminin sürümü; sonraki aşamalarda (CBOM) kırılma olursa artar.</summary>
    public const string SchemaVersion = "cryptoscan/findings/1";

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string ToJson(ScanResult result)
        => JsonSerializer.Serialize(Build(result), Options);

    public static void Write(ScanResult result, string path)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllText(path, ToJson(result) + Environment.NewLine);
    }

    private static Report Build(ScanResult result) => new(
        SchemaVersion,
        new ToolInfo("cryptoscan", ToolVersion()),
        new ScanInfo(
            result.Root,
            result.StartedAt,
            result.FileCount,
            (int)result.Duration.TotalMilliseconds,
            result.RuleIds.ToArray()),
        new SummaryInfo(
            result.Findings.Length,
            result.Findings
                .GroupBy(finding => finding.RuleId, StringComparer.Ordinal)
                .OrderBy(group => group.Key, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.Count(), StringComparer.Ordinal),
            result.Findings
                .GroupBy(finding => finding.Severity)
                .OrderByDescending(group => group.Key)
                .ToDictionary(group => group.Key.ToString(), group => group.Count(), StringComparer.Ordinal)),
        result.Findings.ToArray(),
        result.RuleErrors.IsDefaultOrEmpty ? null : result.RuleErrors.ToArray(),
        result.CompilationErrors.IsDefaultOrEmpty ? null : result.CompilationErrors.ToArray());

    private static string ToolVersion()
        => typeof(FindingsJsonWriter).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    private sealed record Report(
        string Schema,
        ToolInfo Tool,
        ScanInfo Scan,
        SummaryInfo Summary,
        Finding[] Findings,
        string[]? RuleErrors,
        string[]? CompilationErrors);

    private sealed record ToolInfo(string Name, string Version);

    private sealed record ScanInfo(
        string Root,
        DateTimeOffset StartedAt,
        int FileCount,
        int DurationMs,
        string[] Rules);

    private sealed record SummaryInfo(
        int Total,
        Dictionary<string, int> ByRule,
        Dictionary<string, int> BySeverity);
}
