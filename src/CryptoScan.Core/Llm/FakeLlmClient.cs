namespace CryptoScan.Core.Llm;

/// <summary>
/// Testler ve kuru koşu için: yanıtı verilen işlevden üretir, ağ kullanmaz.
/// </summary>
public sealed class FakeLlmClient : ILlmClient
{
    private readonly Func<LlmRequest, string> _respond;

    public FakeLlmClient(Func<LlmRequest, string> respond, string modelId = "fake")
    {
        _respond = respond;
        ModelId = modelId;
    }

    public string ModelId { get; }

    public List<LlmRequest> Requests { get; } = new();

    public Task<string> CompleteAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        Requests.Add(request);
        return Task.FromResult(_respond(request));
    }
}
