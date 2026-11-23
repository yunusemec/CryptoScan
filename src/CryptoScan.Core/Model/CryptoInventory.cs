using System.Collections.Immutable;

namespace CryptoScan.Core.Model;

/// <summary>Bir taramanın kriptografik envanteri (CBOM'un kaynağı).</summary>
public sealed record CryptoInventory
{
    public static CryptoInventory Empty { get; } = new()
    {
        Assets = ImmutableArray<CryptoAsset>.Empty,
    };

    /// <summary>Ada göre sıralanmış varlıklar.</summary>
    public required ImmutableArray<CryptoAsset> Assets { get; init; }

    /// <summary>Envanter geçişi çalıştı mı? (Çalışmadıysa boş envanter ile ayırt edilemez.)</summary>
    public bool Collected { get; init; }

    public int TotalCount => Assets.Length;

    /// <summary>Bulgu üretmiş ya da zayıf sınıflandırılmış varlık sayısı.</summary>
    public int AtRiskCount => Assets.Count(asset => asset.AtRisk);

    public int QuantumVulnerableCount
        => Assets.Count(asset => asset.QuantumStatus == QuantumStatus.QuantumVulnerable);

    public int ClassicallyWeakCount
        => Assets.Count(asset => asset.QuantumStatus == QuantumStatus.ClassicallyWeak);

    public int QuantumResistantCount
        => Assets.Count(asset => asset.QuantumStatus == QuantumStatus.QuantumResistant);

    /// <summary>Tüm varlıkların konum sayısı toplamı.</summary>
    public int OccurrenceCount => Assets.Sum(asset => asset.Occurrences.Length);
}
