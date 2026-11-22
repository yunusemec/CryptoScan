namespace CryptoScan.Core.Model;

/// <summary>
/// Tek bir kriptografik bulgu: hangi kural, hangi dosyanın hangi satır/sütununda,
/// ne kadar önemli, neden sorunlu ve hangi algoritma kullanılıyor.
/// </summary>
public sealed record Finding
{
    /// <summary>Kural kimliği, ör. "CRY002".</summary>
    public required string RuleId { get; init; }

    /// <summary>Tarama köküne göre dosya yolu ("/" ayırıcı ile).</summary>
    public required string File { get; init; }

    /// <summary>1 tabanlı satır numarası.</summary>
    public required int Line { get; init; }

    /// <summary>1 tabanlı sütun numarası.</summary>
    public required int Column { get; init; }

    public required Severity Severity { get; init; }

    /// <summary>Sorunun kısa açıklaması ve önerilen yön.</summary>
    public required string Message { get; init; }

    /// <summary>Tespit edilen algoritma/mod adı, ör. "AES-ECB".</summary>
    public string? Algorithm { get; init; }

    /// <summary>
    /// Sorunun kaynağı <see cref="Line"/> satırındadır; bu liste değerin sonradan
    /// kullanıldığı satırları gösterir (ör. <c>aes.Key = key;</c>). Değerlendirme
    /// yalnızca birincil konumu eşleştirir, bu alan rapor okunurluğu içindir.
    /// </summary>
    public IReadOnlyList<int>? RelatedLines { get; init; }

    public override string ToString() => $"{File}({Line},{Column}): {RuleId} {Message}";
}
