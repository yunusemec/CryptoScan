using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace CryptoScan.Core.Llm;

/// <summary>
/// Yerel Ollama sunucusuna (<c>/api/chat</c>) istek atar. Sıcaklık 0 ve sabit tohumla
/// çalışır; JSON şeması <c>format</c> alanıyla gönderilir (yapılandırılmış çıktı).
/// Kod makineden çıkmaz.
/// </summary>
public sealed class OllamaClient : ILlmClient, IDisposable
{
    private readonly HttpClient _http;
    private readonly LlmOptions _options;

    public OllamaClient(LlmOptions options, HttpClient? http = null)
    {
        _options = options;
        _http = http ?? new HttpClient();
        _http.BaseAddress ??= new Uri(options.Endpoint.TrimEnd('/') + "/");
        _http.Timeout = TimeSpan.FromSeconds(options.TimeoutSeconds);
    }

    public string ModelId => $"ollama:{_options.Model}";

    /// <summary>İstek gövdesi (test edilebilsin diye ayrı).</summary>
    public JsonObject BuildBody(LlmRequest request)
    {
        var body = new JsonObject
        {
            ["model"] = _options.Model,
            ["stream"] = false,
            ["messages"] = new JsonArray(
                new JsonObject { ["role"] = "system", ["content"] = request.System },
                new JsonObject { ["role"] = "user", ["content"] = request.Prompt }),
            ["options"] = new JsonObject
            {
                ["temperature"] = _options.Temperature,
                ["seed"] = _options.Seed,
                ["num_ctx"] = _options.NumCtx,
            },
            ["keep_alive"] = "30m",
        };

        if (!string.IsNullOrWhiteSpace(request.ResponseSchema))
        {
            body["format"] = JsonNode.Parse(request.ResponseSchema);
        }

        if (request.MaxTokens is int maxTokens)
        {
            body["options"]!["num_predict"] = maxTokens;
        }

        if (_options.Think is bool think)
        {
            body["think"] = think;
        }

        return body;
    }

    /// <summary>Geçici sunucu hatalarında (model çalıştırıcısı çöktü, bellek yetmedi) bekleme süreleri.</summary>
    public static readonly TimeSpan[] RetryDelays = { TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(60) };

    public async Task<string> CompleteAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                return await CompleteOnceAsync(request, cancellationToken);
            }
            catch (Exception exception) when (attempt < RetryDelays.Length
                && (exception is HttpRequestException || (exception is TaskCanceledException && !cancellationToken.IsCancellationRequested)))
            {
                // 4 GB GPU'da model çalıştırıcısı ara sıra kilitleniyor ve Ollama onu kendiliğinden
                // yeniden başlatmıyor (ya da istek zaman aşımına düşüyor). Modeli bellekten boşaltmak çalıştırıcıyı sıfırlıyor.
                await UnloadAsync(cancellationToken);
                await Task.Delay(RetryDelays[attempt], cancellationToken);
            }
        }
    }

    /// <summary>Modeli bellekten boşaltır (keep_alive 0). Hata verirse yok sayılır.</summary>
    private async Task UnloadAsync(CancellationToken cancellationToken)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(60));
            using var response = await _http.PostAsJsonAsync(
                "api/generate",
                new JsonObject { ["model"] = _options.Model, ["keep_alive"] = 0 },
                timeout.Token);
        }
        catch (Exception exception) when (exception is HttpRequestException or OperationCanceledException)
        {
            // Boşaltma başarısızsa bekleme ve yeniden deneme yine de yapılır.
        }
    }

    private async Task<string> CompleteOnceAsync(LlmRequest request, CancellationToken cancellationToken)
    {
        using var response = await _http.PostAsJsonAsync("api/chat", BuildBody(request), cancellationToken);
        var text = await response.Content.ReadAsStringAsync(cancellationToken);

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException($"Ollama {(int)response.StatusCode}: {text}");
        }

        using var document = JsonDocument.Parse(text);
        return document.RootElement.GetProperty("message").GetProperty("content").GetString() ?? string.Empty;
    }

    public void Dispose() => _http.Dispose();
}
