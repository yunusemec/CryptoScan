using System.Text.Json.Nodes;
using Json.Schema;

namespace CryptoScan.Tests;

/// <summary>
/// Resmî CycloneDX 1.6 JSON şemasını yükler ve belge doğrular. Şema dosyaları
/// depoda <c>Schemas/</c> altında tutulur (bkz. <c>Schemas/KAYNAK.md</c>);
/// doğrulama ağ erişimi gerektirmez.
///
/// Ana şema iki yardımcı şemaya <c>$ref</c> ile başvurur (SPDX lisans listesi
/// ve JSF imza biçimi); ikisi de kendi <c>$id</c>'leriyle kaydedilmeli, yoksa
/// başvurular çözülemez.
/// </summary>
internal static class CycloneDxSchema
{
    private static readonly Lazy<JsonSchema> BomSchema = new(Load, LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly EvaluationOptions Options = new()
    {
        OutputFormat = OutputFormat.List,
        // Şemanın kendi bildirdiği sürüm: draft-07.
        EvaluateAs = SpecVersion.Draft7,
    };

    public static string Directory => Path.Combine(AppContext.BaseDirectory, "Schemas");

    /// <summary>Belgeyi şemaya göre değerlendirir.</summary>
    public static EvaluationResults Evaluate(string json)
        => BomSchema.Value.Evaluate(JsonNode.Parse(json), Options);

    /// <summary>Belge şemaya uymuyorsa testi, hangi alanın hatalı olduğunu yazarak düşürür.</summary>
    public static void AssertValid(string json)
    {
        var results = Evaluate(json);

        Assert.True(results.IsValid, "CycloneDX 1.6 semasi reddetti:" + Environment.NewLine + Explain(results));
    }

    private static string Explain(EvaluationResults results)
        => string.Join(
            Environment.NewLine,
            results.Details
                .Where(detail => detail.Errors is { Count: > 0 })
                .Take(20)
                .Select(detail =>
                    $"  {detail.InstanceLocation} ({detail.EvaluationPath}): "
                    + string.Join("; ", detail.Errors!.Select(error => $"{error.Key}={error.Value}"))));

    private static JsonSchema Load()
    {
        var bom = JsonSchema.FromFile(Path.Combine(Directory, "bom-1.6.schema.json"));

        SchemaRegistry.Global.Register(JsonSchema.FromFile(Path.Combine(Directory, "spdx.schema.json")));
        SchemaRegistry.Global.Register(JsonSchema.FromFile(Path.Combine(Directory, "jsf-0.82.schema.json")));
        SchemaRegistry.Global.Register(bom);

        return bom;
    }
}
