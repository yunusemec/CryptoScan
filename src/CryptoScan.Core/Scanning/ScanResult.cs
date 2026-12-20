using System.Collections.Immutable;
using CryptoScan.Core.Model;

namespace CryptoScan.Core.Scanning;

/// <summary>Bir taramanın sonucu.</summary>
public sealed record ScanResult
{
    /// <summary>Taranan kök yol.</summary>
    public required string Root { get; init; }

    /// <summary>Dosya, satır, sütun, kural sırasına göre sıralanmış bulgular.</summary>
    public required ImmutableArray<Finding> Findings { get; init; }

    /// <summary>Taranan dosya sayısı.</summary>
    public required int FileCount { get; init; }

    /// <summary>Çalıştırılan kural kimlikleri.</summary>
    public required ImmutableArray<string> RuleIds { get; init; }

    public required DateTimeOffset StartedAt { get; init; }

    public required TimeSpan Duration { get; init; }

    /// <summary>
    /// Hedef kodun derleme hataları (yalnızca
    /// <see cref="ScanRequest.CollectCompilationDiagnostics"/> açıkken doldurulur).
    /// </summary>
    public ImmutableArray<string> CompilationErrors { get; init; } = ImmutableArray<string>.Empty;

    /// <summary>Bir kural çökerse tarama durmaz; hata buraya yazılır.</summary>
    public ImmutableArray<string> RuleErrors { get; init; } = ImmutableArray<string>.Empty;

    /// <summary>
    /// Kriptografik envanter; yalnızca
    /// <see cref="ScanRequest.CollectInventory"/> açıkken doldurulur
    /// (<see cref="CryptoInventory.Collected"/> bunu söyler).
    /// </summary>
    public CryptoInventory Inventory { get; init; } = CryptoInventory.Empty;

    /// <summary>LLM katmanının adayları; yalnızca <see cref="ScanRequest.LlmCandidates"/> doluysa.</summary>
    public ImmutableArray<Llm.LlmCandidate> LlmCandidates { get; init; } = ImmutableArray<Llm.LlmCandidate>.Empty;
}
