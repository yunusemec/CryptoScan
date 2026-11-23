using System.Collections.Immutable;

namespace CryptoScan.Core.Model;

/// <summary>
/// Envanterde tek bir kriptografik varlık: hangi algoritma, hangi
/// parametrelerle, kodun hangi yerlerinde ve hangi bulgularla.
///
/// Aynı algoritma aynı parametrelerle birden çok yerde kullanılıyorsa tek bir
/// varlık olur ve her yer bir <see cref="CryptoAssetOccurrence"/> olarak
/// listelenir (CycloneDX'in bileşen + kanıt modeli). Parametresi farklı olan
/// kullanımlar (AES-CBC ile AES-ECB) ayrı varlıklardır.
/// </summary>
public sealed record CryptoAsset
{
    /// <summary>CycloneDX bileşen kimliği (<c>bom-ref</c>); çıktı içinde tekil.</summary>
    public required string BomRef { get; init; }

    /// <summary>Parametreleriyle birlikte görünen ad, ör. "AES-256-GCM", "RSA-2048".</summary>
    public required string Name { get; init; }

    /// <summary>Parametresiz aile adı, ör. "AES", "SHA-256", "RSA".</summary>
    public required string Family { get; init; }

    public required CryptoAssetType AssetType { get; init; }

    public CryptoPrimitive Primitive { get; init; } = CryptoPrimitive.Unknown;

    public required QuantumStatus QuantumStatus { get; init; }

    /// <summary>Yalnızca <see cref="CryptoAssetType.RelatedCryptoMaterial"/> varlıklarda dolu.</summary>
    public RelatedCryptoMaterialType? MaterialType { get; init; }

    /// <summary>Kodda açıkça belirtilmişse anahtar boyu (bit).</summary>
    public int? KeySizeBits { get; init; }

    public CryptoMode? Mode { get; init; }

    /// <summary>
    /// Modun kodda yazıldığı hâli, ör. "ECB", "GCM", "CTS". CycloneDX'in mod
    /// kümesinde karşılığı olmayan değerler <see cref="CryptoMode.Other"/>'a
    /// düşer; asıl ad burada korunur.
    /// </summary>
    public string? ModeName { get; init; }

    public CryptoPadding? Padding { get; init; }

    /// <summary>Dolgunun kodda yazıldığı hâli, ör. "PKCS7", "OAEP-SHA256", "PSS".</summary>
    public string? PaddingName { get; init; }

    /// <summary>Eliptik eğri adı, ör. "nistP256".</summary>
    public string? Curve { get; init; }

    /// <summary>Anahtar türetmede yineleme sayısı (PBKDF2).</summary>
    public int? Iterations { get; init; }

    /// <summary>
    /// CycloneDX <c>parameterSetIdentifier</c>: anahtar boyu ya da eğri adı.
    /// </summary>
    public string? ParameterSetIdentifier { get; init; }

    /// <summary>Klasik güvenlik düzeyi (bit). Kırık algoritmalar için 0.</summary>
    public int? ClassicalSecurityLevel { get; init; }

    /// <summary>NIST kuantum güvenlik kategorisi (1-5); tanımlı değilse null.</summary>
    public int? NistQuantumSecurityLevel { get; init; }

    public string? Oid { get; init; }

    /// <summary>Kısa açıklama (Türkçe), CycloneDX bileşen açıklaması olarak yazılır.</summary>
    public string? Description { get; init; }

    /// <summary>Varlığın kodda kullanıldığı işlemler (şifreleme, özet, imza...).</summary>
    public ImmutableArray<CryptoFunction> Functions { get; init; } = ImmutableArray<CryptoFunction>.Empty;

    /// <summary>Varlığın görüldüğü yerler; en az bir tane.</summary>
    public required ImmutableArray<CryptoAssetOccurrence> Occurrences { get; init; }

    /// <summary>Bu varlıkla ilişkilendirilmiş kural kimlikleri, ör. ["CRY002"].</summary>
    public ImmutableArray<string> RelatedRuleIds { get; init; } = ImmutableArray<string>.Empty;

    /// <summary>İlişkili bulguların en yüksek önem derecesi.</summary>
    public Severity? MaxFindingSeverity { get; init; }

    /// <summary>
    /// Riskli varlık: ya bir kural bulgusu üretmiş ya da kuantum/klasik olarak
    /// zayıf sınıflandırılmış. Kuantuma dayanıksız varlıklar bu kümenin alt kümesidir.
    /// </summary>
    public bool AtRisk =>
        !RelatedRuleIds.IsDefaultOrEmpty
        || QuantumStatus is QuantumStatus.QuantumVulnerable or QuantumStatus.ClassicallyWeak;

    public override string ToString()
        => $"{Name} [{AssetType}/{Primitive}] {QuantumStatus} x{Occurrences.Length}";
}
