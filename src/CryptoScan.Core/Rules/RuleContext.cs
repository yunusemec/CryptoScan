using CryptoScan.Core.Model;
using Microsoft.CodeAnalysis;

namespace CryptoScan.Core.Rules;

/// <summary>
/// Bir kuralın tek dosya üzerinde çalışması için gereken bağlam.
/// Bulgular buraya bildirilir; kural kimliği otomatik eklenir.
/// </summary>
public sealed class RuleContext
{
    private readonly ICryptoRule _rule;
    private readonly List<Finding> _findings;

    /// <summary>Bu kural + bu dosya için bildirilmiş satırlar (tekilleştirme).</summary>
    private readonly HashSet<int> _reportedLines = new();

    internal RuleContext(
        ICryptoRule rule,
        Compilation compilation,
        SemanticModel semanticModel,
        string filePath,
        List<Finding> findings,
        CancellationToken cancellationToken)
    {
        _rule = rule;
        _findings = findings;
        Compilation = compilation;
        SemanticModel = semanticModel;
        FilePath = filePath;
        CancellationToken = cancellationToken;
    }

    /// <summary>Taranan tüm dosyaları içeren derleme (tipler arası çözümleme için).</summary>
    public Compilation Compilation { get; }

    /// <summary>Bu dosyanın semantic model'i.</summary>
    public SemanticModel SemanticModel { get; }

    /// <summary>Bu dosyanın sözdizimi ağacı.</summary>
    public SyntaxTree Tree => SemanticModel.SyntaxTree;

    /// <summary>Bu dosyanın kök düğümü.</summary>
    public SyntaxNode Root => Tree.GetRoot(CancellationToken);

    /// <summary>Bulgularda kullanılacak dosya yolu.</summary>
    public string FilePath { get; }

    public CancellationToken CancellationToken { get; }

    public void Report(
        Location location,
        string message,
        string? algorithm = null,
        Severity? severity = null,
        IReadOnlyList<int>? relatedLines = null)
    {
        var position = location.GetLineSpan().StartLinePosition;
        _findings.Add(new Finding
        {
            RuleId = _rule.RuleId,
            File = FilePath,
            Line = position.Line + 1,
            Column = position.Character + 1,
            Severity = severity ?? _rule.DefaultSeverity,
            Message = message,
            Algorithm = algorithm,
            RelatedLines = relatedLines is { Count: > 0 } ? relatedLines : null,
        });
    }

    public void Report(SyntaxNode node, string message, string? algorithm = null, Severity? severity = null)
        => Report(node.GetLocation(), message, algorithm, severity);

    /// <summary>
    /// Aynı kuralın aynı satırda ikinci bulgu üretmesini engelleyerek bildirir.
    /// Bir değer birden fazla yoldan (hem bildirim hem kullanım üzerinden) aynı
    /// kaynağa çözümlendiğinde tek bulgu kalır; değerlendirme satır bazında
    /// eşleştiği için bu, mükerrer bulguyu yanlış pozitif saymayı önler.
    /// Döndürülen değer: bulgu eklendi mi?
    /// </summary>
    public bool ReportOnce(
        Location location,
        string message,
        string? algorithm = null,
        Severity? severity = null,
        IReadOnlyList<int>? relatedLines = null)
    {
        var line = location.GetLineSpan().StartLinePosition.Line + 1;
        if (!_reportedLines.Add(line))
        {
            return false;
        }

        Report(location, message, algorithm, severity, relatedLines);
        return true;
    }

    public bool ReportOnce(
        SyntaxNode node,
        string message,
        string? algorithm = null,
        Severity? severity = null,
        IReadOnlyList<int>? relatedLines = null)
        => ReportOnce(node.GetLocation(), message, algorithm, severity, relatedLines);
}
