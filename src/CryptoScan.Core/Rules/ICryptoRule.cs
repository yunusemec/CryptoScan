using CryptoScan.Core.Model;

namespace CryptoScan.Core.Rules;

/// <summary>
/// Tek bir kriptografi kuralı. Her kural, bir sözdizimi ağacı + semantic model
/// çifti üzerinde çalışır ve bulgularını <see cref="RuleContext.Report"/> ile bildirir.
/// </summary>
public interface ICryptoRule
{
    /// <summary>Kural kimliği, ör. "CRY002".</summary>
    string RuleId { get; }

    /// <summary>Kuralın kısa adı.</summary>
    string Title { get; }

    /// <summary>Kuralın bulgularına verdiği varsayılan önem derecesi.</summary>
    Severity DefaultSeverity { get; }

    void Analyze(RuleContext context);
}
