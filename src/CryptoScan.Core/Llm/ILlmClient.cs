namespace CryptoScan.Core.Llm;

/// <summary>Modele giden tek istek. <see cref="ResponseSchema"/> JSON şeması (yapılandırılmış çıktı).</summary>
public sealed record LlmRequest(string System, string Prompt, string ResponseSchema);

/// <summary>LLM sağlayıcısı. Testlerde sahte istemci, ölçümde Ollama kullanılır.</summary>
public interface ILlmClient
{
    /// <summary>Önbellek anahtarına giren model kimliği (ör. "ollama:qwen2.5-coder:3b").</summary>
    string ModelId { get; }

    Task<string> CompleteAsync(LlmRequest request, CancellationToken cancellationToken = default);
}
