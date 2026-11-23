namespace CryptoScan.Core.Model;

/// <summary>
/// Bir varlığın kodda görüldüğü tek bir yer. CycloneDX'te
/// <c>evidence.occurrences</c> öğesine karşılık gelir.
/// </summary>
/// <param name="File">Tarama köküne göre dosya yolu ("/" ayırıcı ile).</param>
/// <param name="Line">1 tabanlı satır numarası.</param>
/// <param name="Column">1 tabanlı sütun numarası.</param>
/// <param name="Offset">Dosya başından karakter cinsinden konum (CycloneDX <c>offset</c>).</param>
/// <param name="Symbol">Konumu çevreleyen üye/tip adı, ör. "VaultService.Encrypt".</param>
/// <param name="Kind">Bu konumun varlıkla ilişkisi.</param>
public sealed record CryptoAssetOccurrence(
    string File,
    int Line,
    int Column,
    int Offset,
    string? Symbol,
    OccurrenceKind Kind)
{
    public override string ToString() => $"{File}:{Line}";
}

/// <summary>Bir konumun varlıkla ilişkisi: algoritma burada mı seçiliyor, yapılandırılıyor, kullanılıyor?</summary>
public enum OccurrenceKind
{
    /// <summary>Algoritma burada koda giriyor: nesne oluşturma, fabrika çağrısı, adla seçim.</summary>
    Introduction,

    /// <summary>Parametre burada veriliyor: <c>aes.Mode = ...</c>, <c>rsa.KeySize = ...</c>.</summary>
    Configuration,

    /// <summary>Algoritma burada kullanılıyor: <c>md5.ComputeHash(...)</c>, <c>aes.CreateEncryptor()</c>.</summary>
    Use,
}
