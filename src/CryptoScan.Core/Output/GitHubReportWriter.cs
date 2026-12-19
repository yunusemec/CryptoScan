using System.Globalization;
using System.Text;
using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Core.Output;

/// <summary>
/// GitHub Actions çıktısı (K-41): iş akışı komutlarıyla satır içi uyarılar
/// (<c>::error file=...,line=...::</c>) ve PR yorumu / iş özeti için Markdown tablo.
/// Uyarılar PR'ın "Files changed" sekmesinde ilgili satırda görünür.
/// </summary>
public static class GitHubReportWriter
{
    /// <summary>PR yorumunu bulup güncellemek için Markdown'ın ilk satırındaki işaret.</summary>
    public const string CommentMarker = "<!-- cryptoscan-report -->";

    /// <summary>Özet tablosundaki en çok satır; fazlası "… ve N bulgu daha" olarak yazılır.</summary>
    public const int MaxTableRows = 100;

    /// <summary>
    /// Önem derecesine göre uyarı düzeyi. Kritik/yüksek kırmızı (error), orta sarı (warning),
    /// düşük/bilgi notice. Komutlar adımın çıkış kodunu değiştirmez.
    /// </summary>
    public static string Level(Severity severity) => severity switch
    {
        Severity.Critical or Severity.High => "error",
        Severity.Medium => "warning",
        _ => "notice",
    };

    /// <summary>
    /// Her bulgu için bir iş akışı komutu. GitHub adım başına her düzeyden sınırlı sayıda
    /// uyarıyı satıra iliştirdiği için önce en önemliler yazılır.
    /// </summary>
    /// <param name="pathPrefix">Bulgu yolunun önüne eklenen, depo köküne göre tarama klasörü ("" ya da "src/").</param>
    public static IEnumerable<string> Annotations(IEnumerable<Finding> findings, string pathPrefix)
        => Ordered(findings).Select(finding =>
            $"::{Level(finding.Severity)} "
            + $"file={EscapeProperty(pathPrefix + finding.File)},"
            + $"line={finding.Line.ToString(CultureInfo.InvariantCulture)},"
            + $"col={finding.Column.ToString(CultureInfo.InvariantCulture)},"
            + $"title={EscapeProperty($"CryptoScan {finding.RuleId}")}"
            + $"::{EscapeData(finding.Message)}");

    /// <summary>
    /// PR yorumu ve <c>$GITHUB_STEP_SUMMARY</c> için Markdown. <paramref name="totalFindings"/>
    /// tüm taramadaki bulgu sayısı; <paramref name="findings"/> yalnızca değişen dosyalara
    /// süzülmüş olabilir.
    /// </summary>
    public static string Summary(
        ScanResult result,
        IReadOnlyCollection<Finding> findings,
        string pathPrefix,
        bool filteredToChangedFiles,
        string? runUrl = null)
    {
        var builder = new StringBuilder();
        builder.AppendLine(CommentMarker);
        builder.AppendLine("## CryptoScan");
        builder.AppendLine();

        var scope = filteredToChangedFiles
            ? $"Bu PR'da değişen dosyalarda **{findings.Count}** bulgu (taramanın tamamında {result.Findings.Length})."
            : $"**{findings.Count}** bulgu.";
        builder.AppendLine(
            $"{result.FileCount.ToString(CultureInfo.InvariantCulture)} dosya tarandı. {scope}");
        builder.AppendLine();

        if (findings.Count == 0)
        {
            builder.AppendLine("Kriptografik sorun bulunmadı.");
            AppendFooter(builder, runUrl);
            return builder.ToString();
        }

        builder.AppendLine("| Kural | Bulgu |");
        builder.AppendLine("|---|---:|");
        foreach (var group in findings.GroupBy(finding => finding.RuleId, StringComparer.Ordinal)
                     .OrderBy(group => group.Key, StringComparer.Ordinal))
        {
            builder.AppendLine($"| {group.Key} {RuleTitle(group.Key)} | {group.Count().ToString(CultureInfo.InvariantCulture)} |");
        }

        builder.AppendLine();
        builder.AppendLine("<details open><summary>Bulgular</summary>");
        builder.AppendLine();
        builder.AppendLine("| Konum | Kural | Önem | Algoritma | Açıklama |");
        builder.AppendLine("|---|---|---|---|---|");

        var ordered = Ordered(findings).ToArray();
        foreach (var finding in ordered.Take(MaxTableRows))
        {
            builder.AppendLine(
                $"| `{EscapeCell(pathPrefix + finding.File)}:{finding.Line.ToString(CultureInfo.InvariantCulture)}` "
                + $"| {finding.RuleId} | {SeverityLabel(finding.Severity)} "
                + $"| {EscapeCell(finding.Algorithm ?? "-")} | {EscapeCell(finding.Message)} |");
        }

        if (ordered.Length > MaxTableRows)
        {
            builder.AppendLine();
            builder.AppendLine($"… ve {(ordered.Length - MaxTableRows).ToString(CultureInfo.InvariantCulture)} bulgu daha (tam liste iş çıktısındaki findings.json'da).");
        }

        builder.AppendLine();
        builder.AppendLine("</details>");
        AppendFooter(builder, runUrl);
        return builder.ToString();
    }

    /// <summary>Önce önem derecesi (yüksekten düşüğe), sonra dosya ve satır.</summary>
    private static IEnumerable<Finding> Ordered(IEnumerable<Finding> findings)
        => findings
            .OrderByDescending(finding => finding.Severity)
            .ThenBy(finding => finding.File, StringComparer.Ordinal)
            .ThenBy(finding => finding.Line)
            .ThenBy(finding => finding.RuleId, StringComparer.Ordinal);

    private static void AppendFooter(StringBuilder builder, string? runUrl)
    {
        builder.AppendLine();
        var footer = "<sub>Yalnızca kural tabanlı tarama (LLM katmanı CI'da çalışmaz). Bulgular inceleme önerisidir.";
        if (!string.IsNullOrWhiteSpace(runUrl))
        {
            footer += $" [Çalıştırma]({runUrl})";
        }

        builder.AppendLine(footer + "</sub>");
    }

    private static string RuleTitle(string ruleId) => ruleId switch
    {
        "CRY001" => "eski/kırık algoritma",
        "CRY002" => "güvensiz şifreleme modu",
        "CRY003" => "gömülü / tahmin edilebilir anahtar",
        "CRY004" => "zayıf rastgelelik",
        "CRY005" => "kuantuma dayanıksız asimetrik",
        _ => string.Empty,
    };

    private static string SeverityLabel(Severity severity) => severity switch
    {
        Severity.Critical => "kritik",
        Severity.High => "yüksek",
        Severity.Medium => "orta",
        Severity.Low => "düşük",
        _ => "bilgi",
    };

    /// <summary>İş akışı komutunun ileti kısmı: %, CR ve LF kaçışlanır.</summary>
    public static string EscapeData(string value)
        => value.Replace("%", "%25").Replace("\r", "%0D").Replace("\n", "%0A");

    /// <summary>İş akışı komutunun özellik değeri: ayrıca ':' ve ',' kaçışlanır.</summary>
    public static string EscapeProperty(string value)
        => EscapeData(value).Replace(":", "%3A").Replace(",", "%2C");

    private static string EscapeCell(string value)
        => value.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");
}
