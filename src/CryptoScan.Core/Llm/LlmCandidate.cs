namespace CryptoScan.Core.Llm;

/// <summary>LLM'e sorulan sorunun türü.</summary>
public enum LlmQuestion
{
    /// <summary>
    /// CRY004 adayı: kuralın bildirmediği bir <c>System.Random</c> çağrısı. Soru:
    /// "bu rastgele değer güvenlik amaçlı mı?" Evet ise CRY004 bulgusu eklenir.
    /// </summary>
    WeakRandomPurpose,

    /// <summary>
    /// CRY003 doğrulaması: kuralın bildirdiği gömülü değer. Soru: "bu değer gerçekten
    /// bir sır mı, yoksa bir ayar/parametre adı mı?" Sır değilse bulgu düşürülür.
    /// </summary>
    SecretVerification,
}

/// <summary>
/// LLM katmanına giden tek bir aday. <see cref="Snippet"/> yorumları ayıklanmış,
/// satır numaralı kod parçasıdır; dosya yolu bilerek konmaz (corpus klasör adları
/// kural kimliğini ele verir).
/// </summary>
public sealed record LlmCandidate
{
    public required LlmQuestion Question { get; init; }

    /// <summary>İlgili kural: CRY004 ya da CRY003.</summary>
    public required string RuleId { get; init; }

    /// <summary>Tarama köküne göre dosya yolu (bulgu eşleştirmesi için; prompt'a girmez).</summary>
    public required string File { get; init; }

    /// <summary>1 tabanlı satır: CRY004'te Random çağrısının, CRY003'te bulgunun satırı.</summary>
    public required int Line { get; init; }

    public required int Column { get; init; }

    /// <summary>İşaretli satırdaki ifade (ör. <c>rng.Next(100000, 999999)</c>).</summary>
    public required string Subject { get; init; }

    /// <summary>Prompt'a giden kod parçası; işaretli satır "&gt;&gt;" ile başlar.</summary>
    public required string Snippet { get; init; }
}
