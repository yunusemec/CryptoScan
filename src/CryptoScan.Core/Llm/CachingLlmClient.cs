using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CryptoScan.Core.Llm;

/// <summary>
/// Yanıtları JSONL dosyasında saklar: aynı model + aynı prompt ikinci kez sorulmaz.
/// Ölçümün tekrarlanabilirliği buna dayanır: önbellekle yeniden koşmak aynı sayıları verir.
/// </summary>
public sealed class CachingLlmClient : ILlmClient
{
    private readonly ILlmClient _inner;
    private readonly string? _path;
    private readonly Dictionary<string, string> _entries = new(StringComparer.Ordinal);
    private readonly string _settingsKey;

    /// <param name="settingsKey">Yanıtı etkileyen ayarlar (sıcaklık, tohum, bağlam): anahtara girer.</param>
    public CachingLlmClient(ILlmClient inner, string? path, string settingsKey = "")
    {
        _inner = inner;
        _path = path;
        _settingsKey = settingsKey;

        if (path is not null && File.Exists(path))
        {
            foreach (var line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                var entry = JsonSerializer.Deserialize<Entry>(line);
                if (entry is not null)
                {
                    _entries[entry.Key] = entry.Response;
                }
            }
        }
    }

    public string ModelId => _inner.ModelId;

    public int Hits { get; private set; }

    public int Misses { get; private set; }

    public string KeyOf(LlmRequest request)
    {
        var material = string.Join('\u0001', ModelId, _settingsKey, request.System, request.Prompt, request.ResponseSchema);
        if (request.MaxTokens is int maxTokens)
        {
            // Eski anahtarlar (sınırsız istekler) değişmesin diye yalnızca verilince eklenir.
            material += $"\u0001max={maxTokens}";
        }

        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material))).ToLowerInvariant();
    }

    public async Task<string> CompleteAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        var key = KeyOf(request);
        if (_entries.TryGetValue(key, out var cached))
        {
            Hits++;
            return cached;
        }

        Misses++;
        var response = await _inner.CompleteAsync(request, cancellationToken);
        _entries[key] = response;

        if (_path is not null)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_path))!);
            await File.AppendAllTextAsync(
                _path,
                JsonSerializer.Serialize(new Entry(key, ModelId, response)) + "\n",
                cancellationToken);
        }

        return response;
    }

    private sealed record Entry(string Key, string Model, string Response);
}
