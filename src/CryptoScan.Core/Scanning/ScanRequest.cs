using System.Collections.Immutable;

namespace CryptoScan.Core.Scanning;

/// <summary>Bir tarama isteğinin ayarları.</summary>
public sealed record ScanRequest
{
    /// <summary>Taranacak klasör ya da tek .cs dosyası.</summary>
    public required string RootPath { get; init; }

    /// <summary>
    /// Yalnızca bu kural kimlikleri çalıştırılır. Boşsa uygulanmış tüm kurallar çalışır.
    /// </summary>
    public ImmutableArray<string> RuleIds { get; init; } = ImmutableArray<string>.Empty;

    /// <summary>
    /// Hedef kodun derleme hatalarını da topla. Tüm dosyaların bağlanmasını gerektirdiği
    /// için pahalıdır; eksik referans teşhisi dışında gerekmez.
    /// </summary>
    public bool CollectCompilationDiagnostics { get; init; }

    /// <summary>
    /// Kriptografik envanteri de topla (CBOM çıktısının kaynağı). Kuralların
    /// yanında ayrı bir geçiş çalıştırdığı için varsayılan olarak kapalıdır;
    /// bulgular bu seçenekten etkilenmez.
    /// </summary>
    public bool CollectInventory { get; init; }

    /// <summary>
    /// Doluysa kurallardan sonra LLM katmanının adayları da toplanır (M4, K-33).
    /// Tarama LLM'i çağırmaz; adaylar <see cref="Llm.HybridAnalyzer"/>'a verilir.
    /// Bulgular bu seçenekten etkilenmez.
    /// </summary>
    public Llm.LlmOptions? LlmCandidates { get; init; }
}
