using System.Collections.Immutable;

namespace CryptoScan.Core.Rules;

/// <summary>Kural kayıt defteri.</summary>
public static class RuleCatalog
{
    /// <summary>İlk sürüm için planlanan tüm kurallar (CLAUDE.md listesi).</summary>
    public static ImmutableArray<string> PlannedRuleIds { get; } =
        ImmutableArray.Create("CRY001", "CRY002", "CRY003", "CRY004", "CRY005");

    /// <summary>Şu anda uygulanmış kuralların yeni örneklerini üretir.</summary>
    public static ImmutableArray<ICryptoRule> CreateDefaultRules()
        => ImmutableArray.Create<ICryptoRule>(
            new BrokenAlgorithmRule(),
            new InsecureCipherModeRule(),
            new HardcodedSecretRule(),
            new WeakRandomnessRule(),
            new QuantumVulnerableAlgorithmRule());

    /// <summary>Uygulanmış kural kimlikleri.</summary>
    public static ImmutableArray<string> ImplementedRuleIds { get; } =
        CreateDefaultRules()
            .Select(rule => rule.RuleId)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToImmutableArray();
}
