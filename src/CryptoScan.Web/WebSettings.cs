using CryptoScan.Core.Llm;

namespace CryptoScan.Web;

/// <summary>
/// Web arayüzünün ayarları. LLM ayarları ölçümde kullanılan dondurulmuş dosyalardır
/// (K-33, K-37): sınıflandırma <c>configs/llm-qwen3-4b.json</c>, düzeltme
/// <c>configs/llm-qwen25coder3b.json</c>. Dosya bulunamazsa LLM özellikleri kapalı kalır.
/// </summary>
public sealed class WebSettings
{
    public LlmOptions? HybridOptions { get; init; }

    public LlmOptions? FixOptions { get; init; }

    /// <summary>LLM ayarı yüklenemediyse nedeni (arayüzde gösterilir).</summary>
    public string? LlmConfigError { get; init; }

    /// <summary>Yanıt önbelleği (JSONL); null ise önbellek yalnızca bellekte.</summary>
    public string? CachePath { get; init; }

    /// <summary>"Örnek yükle" düğmesinin okuduğu klasör.</summary>
    public string? SamplesPath { get; init; }

    /// <summary>
    /// Depo kökünü çalışma klasöründen ve uygulama klasöründen yukarı doğru arar
    /// (<c>configs/</c> klasörü olan ilk klasör). Yapılandırmadaki açık yollar önceliklidir.
    /// </summary>
    public static WebSettings Load(IConfiguration configuration)
    {
        var root = FindRepoRoot(Directory.GetCurrentDirectory()) ?? FindRepoRoot(AppContext.BaseDirectory);
        string? Resolve(string key, string relative)
            => configuration[key] is { Length: > 0 } explicitPath
                ? Path.GetFullPath(explicitPath)
                : root is null ? null : Path.Combine(root, relative);

        var hybridPath = Resolve("CryptoScan:HybridConfig", Path.Combine("configs", "llm-qwen3-4b.json"));
        var fixPath = Resolve("CryptoScan:FixConfig", Path.Combine("configs", "llm-qwen25coder3b.json"));

        LlmOptions? hybrid = null;
        LlmOptions? fix = null;
        string? error = null;
        try
        {
            hybrid = hybridPath is not null && File.Exists(hybridPath) ? LlmOptions.Load(hybridPath) : null;
            fix = fixPath is not null && File.Exists(fixPath) ? LlmOptions.Load(fixPath) : null;
            if (hybrid is null || fix is null)
            {
                error = "LLM ayar dosyaları (configs/llm-*.json) bulunamadı.";
            }
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException or System.Text.Json.JsonException)
        {
            error = $"LLM ayarı okunamadı: {exception.Message}";
        }

        var samples = Resolve("CryptoScan:Samples", Path.Combine("samples", "demo"));
        var cache = configuration["CryptoScan:Cache"] is { Length: > 0 } cachePath
            ? Path.GetFullPath(cachePath)
            : root is null ? null : Path.Combine(root, "data", "web", "llm-cache.jsonl");

        return new WebSettings
        {
            HybridOptions = hybrid,
            FixOptions = fix,
            LlmConfigError = error,
            CachePath = cache,
            SamplesPath = samples is not null && Directory.Exists(samples) ? samples : null,
        };
    }

    private static string? FindRepoRoot(string start)
    {
        for (var directory = new DirectoryInfo(start); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "configs", "llm-qwen3-4b.json")))
            {
                return directory.FullName;
            }
        }

        return null;
    }
}
