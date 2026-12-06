using System.Text.Json;
using System.Text.Json.Serialization;

namespace CryptoScan.Core.Llm;

/// <summary>
/// LLM katmanının ayarları (<c>configs/llm*.json</c>). Ölçümde ayar dosyası
/// dondurulur ve sonuç klasörüne kopyalanır (K-21, K-33).
/// </summary>
public sealed record LlmOptions
{
    /// <summary>Prompt metinlerinin sürümü; önbellek anahtarına girer.</summary>
    public string PromptVersion { get; init; } = LlmPrompts.Version;

    public string Provider { get; init; } = "ollama";

    public string Endpoint { get; init; } = "http://localhost:11434";

    public string Model { get; init; } = "qwen2.5-coder:3b";

    public double Temperature { get; init; }

    public int Seed { get; init; } = 20261206;

    public int NumCtx { get; init; } = 4096;

    /// <summary>
    /// Düşünen modellerde (qwen3) düşünme kipi. null ise istekte gönderilmez;
    /// düşünmeyen modeller bu alanı tanımayabilir.
    /// </summary>
    public bool? Think { get; init; }

    public int TimeoutSeconds { get; init; } = 300;

    /// <summary>Kuralın bildirmediği Random çağrılarını CRY004 adayı olarak sor.</summary>
    public bool Cry004Candidates { get; init; } = true;

    /// <summary>
    /// CRY003 doğrulaması: "off"; "literal" (bildirim yolu, yalnızca koda gömülü sabitler, K-34);
    /// "declaration" (bildirim yolu, tahmin edilebilir değerler dahil, M4 ilk sürüm); "all".
    /// </summary>
    public string VerifyCry003 { get; init; } = "literal";

    /// <summary>Kod parçasının en fazla satır sayısı.</summary>
    public int SnippetMaxLines { get; init; } = 40;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    public static LlmOptions Load(string path)
    {
        var options = JsonSerializer.Deserialize<LlmOptions>(File.ReadAllText(path), JsonOptions)
                      ?? throw new InvalidDataException($"{path}: boş ayar dosyası");
        options.Validate();
        return options;
    }

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);

    public void Validate()
    {
        if (VerifyCry003 is not ("off" or "literal" or "declaration" or "all"))
        {
            throw new InvalidDataException($"verifyCry003 'off', 'literal', 'declaration' ya da 'all' olmalı: {VerifyCry003}");
        }

        if (PromptVersion != LlmPrompts.Version)
        {
            throw new InvalidDataException(
                $"promptVersion {PromptVersion}, koddaki prompt sürümü {LlmPrompts.Version}. Ayar dosyası başka bir prompt için yazılmış.");
        }

        if (SnippetMaxLines < 5)
        {
            throw new InvalidDataException("snippetMaxLines en az 5 olmalı.");
        }
    }
}
