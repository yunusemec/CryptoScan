namespace CryptoScan.Core.Llm;

/// <summary>
/// Modele giden tek istek. <see cref="ResponseSchema"/> JSON şeması (yapılandırılmış çıktı);
/// boşsa serbest metin istenir (düzeltme önerisi, K-37). <see cref="MaxTokens"/> üretilecek en çok jeton.
/// </summary>
public sealed record LlmRequest(string System, string Prompt, string ResponseSchema, int? MaxTokens = null);

/// <summary>LLM sağlayıcısı. Testlerde sahte istemci, ölçümde Ollama kullanılır.</summary>
public interface ILlmClient
{
    /// <summary>Önbellek anahtarına giren model kimliği (ör. "ollama:qwen2.5-coder:3b").</summary>
    string ModelId { get; }

    Task<string> CompleteAsync(LlmRequest request, CancellationToken cancellationToken = default);
}
