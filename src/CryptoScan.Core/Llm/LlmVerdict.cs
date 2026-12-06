using System.Text.Json;

namespace CryptoScan.Core.Llm;

/// <summary>LLM'in bir aday için verdiği karar.</summary>
public sealed record LlmVerdict(string Label, string Reason)
{
    /// <summary>Yanıt çözülemezse kullanılan karar: kural tabanlı sonuç değişmez.</summary>
    public const string Unparseable = "unparseable";

    /// <summary>
    /// Modelin JSON yanıtını okur. Biçim bozuksa ya da etiket izinli değerlerden
    /// biri değilse <see cref="Unparseable"/> döner; katman bu durumda hiçbir şeyi değiştirmez.
    /// </summary>
    public static LlmVerdict Parse(string? raw, IReadOnlyCollection<string> allowedLabels)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new LlmVerdict(Unparseable, "boş yanıt");
        }

        var text = raw.Trim();

        // Bazı modeller JSON'u ``` bloğuna sarar ya da önüne düşünce metni koyar.
        var start = text.IndexOf('{');
        var end = text.LastIndexOf('}');
        if (start < 0 || end <= start)
        {
            return new LlmVerdict(Unparseable, Truncate(text));
        }

        try
        {
            using var document = JsonDocument.Parse(text[start..(end + 1)]);
            var root = document.RootElement;

            var label = root.TryGetProperty("label", out var labelElement) && labelElement.ValueKind == JsonValueKind.String
                ? labelElement.GetString()!.Trim().ToLowerInvariant()
                : null;
            var reason = root.TryGetProperty("reason", out var reasonElement) && reasonElement.ValueKind == JsonValueKind.String
                ? reasonElement.GetString()!.Trim()
                : string.Empty;

            return label is not null && allowedLabels.Contains(label)
                ? new LlmVerdict(label, reason)
                : new LlmVerdict(Unparseable, Truncate(text));
        }
        catch (JsonException)
        {
            return new LlmVerdict(Unparseable, Truncate(text));
        }
    }

    private static string Truncate(string text) => text.Length <= 200 ? text : text[..200];
}
