namespace CryptoScan.Evaluate;

/// <summary>Corpus dosyasındaki tek bir <c>// EXPECT:</c> etiketi.</summary>
/// <param name="File">Corpus köküne göre dosya yolu.</param>
/// <param name="RuleId">Beklenen kural kimliği.</param>
/// <param name="Line">İhlalin beklendiği 1 tabanlı satır.</param>
/// <param name="LabelLine">Etiket yorumunun kendi satırı (teşhis mesajları için).</param>
public sealed record ExpectedLabel(string File, string RuleId, int Line, int LabelLine);

/// <summary>Bir corpus dosyasından çıkarılan beklentiler.</summary>
/// <param name="File">Corpus köküne göre dosya yolu.</param>
/// <param name="Labels">Dosyadaki ihlal etiketleri.</param>
/// <param name="DeclaredClean">Dosya <c>// EXPECT: NONE</c> ile temiz ilan edilmiş mi.</param>
/// <param name="Problems">Etiketleme tutarsızlıkları (yalnızca bildirilir, düzeltilmez).</param>
public sealed record FileExpectations(
    string File,
    IReadOnlyList<ExpectedLabel> Labels,
    bool DeclaredClean,
    IReadOnlyList<string> Problems);
