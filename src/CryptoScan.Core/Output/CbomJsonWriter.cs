using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Core.Output;

/// <summary>
/// Envanteri CycloneDX 1.6 CBOM belgesi olarak yazar: her kriptografik varlık
/// bir <c>cryptographic-asset</c> bileşenidir, konumlar
/// <c>evidence.occurrences</c> altında verilir, uygulamanın bu varlıklara
/// bağımlılığı <c>dependencies</c> grafiğinde gösterilir.
///
/// Şemada karşılığı olmayan iki bilgi <c>cryptoscan:</c> önekli
/// <c>properties</c> çiftleriyle taşınır:
///   - <b>kuantum durumu</b> (<c>cryptoscan:quantumStatus</c>) — tanımlı
///     olduğu yerde <c>nistQuantumSecurityLevel</c> ile birlikte,
///   - <b>ilişkili bulgular</b> (<c>cryptoscan:finding</c>, her kural için bir
///     çift; CycloneDX özellikleri yinelenen ada izin verir).
///
/// Çıktı <see cref="CbomOptions"/> ile verilen seri numarası ve zaman damgasıyla
/// yinelenebilir; verilmezse spesifikasyonun beklediği gibi yeni bir UUID üretilir.
/// </summary>
public static class CbomJsonWriter
{
    public const string SpecVersion = "1.6";

    public const string SchemaUrl = "http://cyclonedx.org/schema/bom-1.6.schema.json";

    /// <summary>Araca özgü özelliklerin önadı.</summary>
    public const string PropertyPrefix = "cryptoscan:";

    private const string ToolBomRef = "tool/cryptoscan";

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string ToJson(ScanResult result, CbomOptions? options = null)
        => JsonSerializer.Serialize(Build(result, options ?? new CbomOptions()), Options);

    public static void Write(ScanResult result, string path, CbomOptions? options = null)
    {
        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllText(path, ToJson(result, options) + Environment.NewLine);
    }

    private static Bom Build(ScanResult result, CbomOptions options)
    {
        var inventory = result.Inventory;
        var applicationName = options.ComponentName ?? RootName(result.Root);
        var applicationRef = "application/" + applicationName;

        var components = inventory.Assets.Select(Component).ToList();

        var dependencies = new List<BomDependency>
        {
            new(applicationRef, components.Count == 0
                ? null
                : components.Select(component => component.BomRef!).ToList()),
        };

        // Spesifikasyon, kendi bağımlılığı olmayan bileşenlerin de grafikte boş
        // öğe olarak bildirilmesini ister.
        dependencies.AddRange(components.Select(component => new BomDependency(component.BomRef!, null)));

        return new Bom(
            SchemaUrl,
            "CycloneDX",
            SpecVersion,
            options.SerialNumber ?? $"urn:uuid:{Guid.NewGuid()}",
            options.Version,
            new BomMetadata(
                options.Timestamp ?? result.StartedAt,
                new[] { new BomLifecycle("pre-build") },
                new BomTools(new[]
                {
                    new BomComponent(
                        "application",
                        ToolBomRef,
                        "cryptoscan",
                        ToolVersion(),
                        "C# kriptografik kod analizi ve kuantum sonrası geçiş aracı",
                        null,
                        null,
                        null,
                        null),
                }),
                new BomComponent(
                    "application",
                    applicationRef,
                    applicationName,
                    null,
                    null,
                    null,
                    null,
                    null,
                    null),
                SummaryProperties(result)),
            components,
            dependencies);
    }

    private static BomComponent Component(CryptoAsset asset) => new(
        "cryptographic-asset",
        asset.BomRef,
        asset.Name,
        null,
        asset.Description,
        Tags(asset),
        new CryptoPropertiesDto(
            CycloneDxNames.AssetType(asset.AssetType),
            asset.AssetType == CryptoAssetType.Algorithm ? AlgorithmProperties(asset) : null,
            asset.AssetType == CryptoAssetType.RelatedCryptoMaterial
                ? new RelatedCryptoMaterialPropertiesDto(
                    CycloneDxNames.MaterialType(asset.MaterialType ?? RelatedCryptoMaterialType.Unknown))
                : null,
            asset.Oid),
        asset.Occurrences.IsDefaultOrEmpty
            ? null
            : new ComponentEvidence(asset.Occurrences.Select(Occurrence).ToList()),
        AssetProperties(asset));

    private static AlgorithmPropertiesDto AlgorithmProperties(CryptoAsset asset) => new(
        CycloneDxNames.Primitive(asset.Primitive),
        asset.ParameterSetIdentifier,
        asset.Curve,
        // Taranan kod yönetilen bir .NET uygulaması: yazılım, düz RAM, platformdan bağımsız.
        "software-plain-ram",
        "generic",
        asset.Mode is { } mode ? CycloneDxNames.Mode(mode) : null,
        asset.Padding is { } padding ? CycloneDxNames.Padding(padding) : null,
        asset.Functions.IsDefaultOrEmpty
            ? null
            : asset.Functions.Select(CycloneDxNames.Function).ToList(),
        asset.ClassicalSecurityLevel,
        asset.NistQuantumSecurityLevel);

    private static BomOccurrence Occurrence(CryptoAssetOccurrence occurrence) => new(
        occurrence.File,
        occurrence.Line,
        occurrence.Offset,
        occurrence.Symbol,
        OccurrenceContext(occurrence.Kind));

    /// <summary>Konumun varlıkla ilişkisi; şemada alanı olmadığı için bağlam metni olarak yazılır.</summary>
    private static string OccurrenceContext(OccurrenceKind kind) => kind switch
    {
        OccurrenceKind.Introduction => "algoritma burada seçiliyor",
        OccurrenceKind.Configuration => "parametre burada veriliyor",
        _ => "algoritma burada kullanılıyor",
    };

    private static List<string> Tags(CryptoAsset asset)
    {
        var tags = new List<string> { CycloneDxNames.QuantumStatus(asset.QuantumStatus) };

        if (asset.AtRisk)
        {
            tags.Add("at-risk");
        }

        return tags;
    }

    private static List<BomProperty> AssetProperties(CryptoAsset asset)
    {
        var properties = new List<BomProperty>
        {
            Property("quantumStatus", CycloneDxNames.QuantumStatus(asset.QuantumStatus)),
            Property("quantumStatusLabel", CycloneDxNames.QuantumStatusLabel(asset.QuantumStatus)),
            Property("atRisk", asset.AtRisk ? "true" : "false"),
            Property("family", asset.Family),
        };

        if (asset.ModeName is { } modeName)
        {
            properties.Add(Property("modeName", modeName));
        }

        if (asset.PaddingName is { } paddingName)
        {
            properties.Add(Property("paddingName", paddingName));
        }

        if (asset.Iterations is { } iterations)
        {
            properties.Add(Property("iterations", Number(iterations)));
        }

        // CycloneDX özellikleri yinelenen ada izin verir: her kural kendi çiftini alır.
        foreach (var ruleId in asset.RelatedRuleIds)
        {
            properties.Add(Property("finding", ruleId));
        }

        if (asset.MaxFindingSeverity is { } severity)
        {
            properties.Add(Property("findingSeverity", CycloneDxNames.Severity(severity)));
        }

        return properties;
    }

    private static List<BomProperty> SummaryProperties(ScanResult result)
    {
        var inventory = result.Inventory;

        return new List<BomProperty>
        {
            Property("scan:root", result.Root),
            Property("scan:files", Number(result.FileCount)),
            Property("scan:rules", string.Join(",", result.RuleIds)),
            Property("scan:findings", Number(result.Findings.Length)),
            Property("assets:total", Number(inventory.TotalCount)),
            Property("assets:atRisk", Number(inventory.AtRiskCount)),
            Property("assets:quantumVulnerable", Number(inventory.QuantumVulnerableCount)),
            Property("assets:classicallyWeak", Number(inventory.ClassicallyWeakCount)),
            Property("assets:quantumResistant", Number(inventory.QuantumResistantCount)),
            Property("assets:occurrences", Number(inventory.OccurrenceCount)),
        };
    }

    private static BomProperty Property(string name, string value) => new(PropertyPrefix + name, value);

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string RootName(string root)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            return "scan";
        }

        var full = Path.GetFullPath(root);
        var name = File.Exists(full)
            ? Path.GetFileNameWithoutExtension(full)
            : Path.GetFileName(full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));

        return string.IsNullOrEmpty(name) ? "scan" : name;
    }

    private static string ToolVersion()
        => typeof(CbomJsonWriter).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    // ---- CycloneDX 1.6 belge modeli (yalnızca kullandığımız alanlar) ----

    private sealed record Bom(
        [property: JsonPropertyName("$schema")] string Schema,
        string BomFormat,
        string SpecVersion,
        string? SerialNumber,
        int Version,
        BomMetadata Metadata,
        IReadOnlyList<BomComponent> Components,
        IReadOnlyList<BomDependency>? Dependencies);

    private sealed record BomMetadata(
        DateTimeOffset Timestamp,
        IReadOnlyList<BomLifecycle>? Lifecycles,
        BomTools? Tools,
        BomComponent? Component,
        IReadOnlyList<BomProperty>? Properties);

    private sealed record BomLifecycle(string Phase);

    private sealed record BomTools(IReadOnlyList<BomComponent> Components);

    private sealed record BomComponent(
        string Type,
        [property: JsonPropertyName("bom-ref")] string? BomRef,
        string Name,
        string? Version,
        string? Description,
        IReadOnlyList<string>? Tags,
        CryptoPropertiesDto? CryptoProperties,
        ComponentEvidence? Evidence,
        IReadOnlyList<BomProperty>? Properties);

    private sealed record CryptoPropertiesDto(
        string AssetType,
        AlgorithmPropertiesDto? AlgorithmProperties,
        RelatedCryptoMaterialPropertiesDto? RelatedCryptoMaterialProperties,
        string? Oid);

    private sealed record AlgorithmPropertiesDto(
        string? Primitive,
        string? ParameterSetIdentifier,
        string? Curve,
        string? ExecutionEnvironment,
        string? ImplementationPlatform,
        string? Mode,
        string? Padding,
        IReadOnlyList<string>? CryptoFunctions,
        int? ClassicalSecurityLevel,
        int? NistQuantumSecurityLevel);

    private sealed record RelatedCryptoMaterialPropertiesDto(string Type);

    private sealed record ComponentEvidence(IReadOnlyList<BomOccurrence> Occurrences);

    private sealed record BomOccurrence(
        string Location,
        int? Line,
        int? Offset,
        string? Symbol,
        string? AdditionalContext);

    private sealed record BomProperty(string Name, string Value);

    private sealed record BomDependency(string Ref, IReadOnlyList<string>? DependsOn);
}

/// <summary>CBOM çıktısının üretilmesini etkileyen ayarlar.</summary>
public sealed record CbomOptions
{
    /// <summary>
    /// <c>urn:uuid:...</c> biçiminde belge seri numarası. Verilmezse her
    /// çalıştırmada yeni bir UUID üretilir (spesifikasyonun beklediği davranış);
    /// yinelenebilir çıktı gereken yerlerde (testler, karşılaştırma) sabitlenir.
    /// </summary>
    public string? SerialNumber { get; init; }

    /// <summary>Belge zaman damgası; verilmezse taramanın başlama zamanı.</summary>
    public DateTimeOffset? Timestamp { get; init; }

    /// <summary>Taranan uygulamanın adı; verilmezse tarama kökünün klasör adı.</summary>
    public string? ComponentName { get; init; }

    /// <summary>Belge sürümü (aynı seri numarasının kaçıncı yayımı).</summary>
    public int Version { get; init; } = 1;
}
