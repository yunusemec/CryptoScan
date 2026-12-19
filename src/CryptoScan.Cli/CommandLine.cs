using System.Collections.Immutable;
using System.Globalization;
using CryptoScan.Core.Model;
using CryptoScan.Core.Output;
using CryptoScan.Core.Rules;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Cli;

/// <summary>cryptoscan komut satırı arayüzü.</summary>
public static class CommandLine
{
    private const int ExitSuccess = 0;
    private const int ExitFindings = 1;
    private const int ExitError = 2;

    public static int Run(string[] args, TextWriter output, TextWriter error)
    {
        if (args.Length == 0)
        {
            PrintUsage(output);
            return ExitError;
        }

        var command = args[0];

        if (command is "--help" or "-h" or "help")
        {
            PrintUsage(output);
            return ExitSuccess;
        }

        if (command is "--version" or "-v")
        {
            output.WriteLine(Version());
            return ExitSuccess;
        }

        try
        {
            return command switch
            {
                "scan" => RunScan(args.Skip(1).ToArray(), output, error),
                "cbom" => RunCbom(args.Skip(1).ToArray(), output, error),
                "rules" => RunRules(output),
                _ => UnknownCommand(command, error),
            };
        }
        catch (Exception exception)
        {
            error.WriteLine($"hata: {exception.Message}");
            return ExitError;
        }
    }

    private static int UnknownCommand(string command, TextWriter error)
    {
        error.WriteLine($"hata: bilinmeyen komut: {command}");
        error.WriteLine("kullanim: cryptoscan scan <klasor> [--out findings.json]");
        error.WriteLine("          cryptoscan cbom <klasor> [--out cbom.json]");
        return ExitError;
    }

    private static int RunScan(string[] args, TextWriter output, TextWriter error)
    {
        string? path = null;
        string? outPath = null;
        var format = "text";
        var rules = new List<string>();
        var failOnFindings = false;
        var verbose = false;
        string? summaryPath = null;
        string? onlyFilesPath = null;
        string? runUrl = null;

        for (var index = 0; index < args.Length; index++)
        {
            var argument = args[index];

            switch (argument)
            {
                case "--out" or "-o":
                    outPath = NextValue(args, ref index, argument);
                    break;

                case "--summary-out":
                    summaryPath = NextValue(args, ref index, argument);
                    break;

                case "--only-files":
                    onlyFilesPath = NextValue(args, ref index, argument);
                    break;

                case "--run-url":
                    runUrl = NextValue(args, ref index, argument);
                    break;

                case "--rules" or "-r":
                    rules.AddRange(NextValue(args, ref index, argument)
                        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                    break;

                case "--format" or "-f":
                    format = NextValue(args, ref index, argument).ToLowerInvariant();
                    break;

                case "--fail-on-findings":
                    failOnFindings = true;
                    break;

                case "--verbose":
                    verbose = true;
                    break;

                default:
                    if (argument.StartsWith('-'))
                    {
                        error.WriteLine($"hata: bilinmeyen secenek: {argument}");
                        return ExitError;
                    }

                    if (path is not null)
                    {
                        error.WriteLine($"hata: birden fazla yol verildi: {path}, {argument}");
                        return ExitError;
                    }

                    path = argument;
                    break;
            }
        }

        if (path is null)
        {
            error.WriteLine("hata: taranacak klasor belirtilmedi.");
            error.WriteLine("kullanim: cryptoscan scan <klasor> [--out findings.json]");
            return ExitError;
        }

        if (format is not ("text" or "json" or "github"))
        {
            error.WriteLine($"hata: bilinmeyen bicim: {format} (text, json veya github)");
            return ExitError;
        }

        var unknownRules = rules
            .Where(rule => !RuleCatalog.ImplementedRuleIds.Contains(rule, StringComparer.OrdinalIgnoreCase))
            .ToArray();

        if (unknownRules.Length > 0)
        {
            error.WriteLine(
                $"hata: uygulanmamis kural: {string.Join(", ", unknownRules)} "
                + $"(uygulanmis: {string.Join(", ", RuleCatalog.ImplementedRuleIds)})");
            return ExitError;
        }

        var scanner = new CryptoScanner();
        var result = scanner.Scan(new ScanRequest
        {
            RootPath = path,
            RuleIds = rules.ToImmutableArray(),
            CollectCompilationDiagnostics = verbose,
        });

        // GitHub çıktısında yollar çalışma klasörüne (Actions'ta depo kökü) göre yazılır.
        var pathPrefix = PathPrefix(path);
        var reported = result.Findings;
        if (onlyFilesPath is not null)
        {
            var wanted = ReadPathList(onlyFilesPath);
            reported = reported.Where(finding => wanted.Contains(pathPrefix + finding.File)).ToImmutableArray();
        }

        if (format == "json")
        {
            output.WriteLine(FindingsJsonWriter.ToJson(result with { Findings = reported }));
        }
        else if (format == "github")
        {
            foreach (var line in GitHubReportWriter.Annotations(reported, pathPrefix))
            {
                output.WriteLine(line);
            }

            output.WriteLine($"{result.FileCount} dosya tarandi, {result.Findings.Length} bulgu, raporlanan {reported.Length}");
        }
        else
        {
            WriteTextReport(result with { Findings = reported }, output, verbose);
        }

        if (outPath is not null)
        {
            FindingsJsonWriter.Write(result, outPath);
            if (format == "text")
            {
                output.WriteLine($"JSON yazildi: {outPath}");
            }
        }

        if (summaryPath is not null)
        {
            var summary = GitHubReportWriter.Summary(result, reported, pathPrefix, onlyFilesPath is not null, runUrl);
            var directory = Path.GetDirectoryName(Path.GetFullPath(summaryPath));
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
            }

            File.WriteAllText(summaryPath, summary);
        }

        foreach (var ruleError in result.RuleErrors)
        {
            error.WriteLine($"uyari: kural hatasi: {ruleError}");
        }

        return failOnFindings && reported.Length > 0 ? ExitFindings : ExitSuccess;
    }

    /// <summary>
    /// Tarama kökünün çalışma klasörüne göre yolu, "/" ile biten önek olarak ("" ya da "src/").
    /// Bulgu yolları köke göre olduğu için GitHub uyarılarında bu önek eklenir.
    /// </summary>
    internal static string PathPrefix(string scanPath)
    {
        var full = Path.GetFullPath(scanPath);
        var root = File.Exists(full) ? Path.GetDirectoryName(full) ?? full : full;
        var relative = Path.GetRelativePath(Directory.GetCurrentDirectory(), root).Replace('\\', '/');
        return relative is "." or "" ? string.Empty : relative.TrimEnd('/') + "/";
    }

    /// <summary>Satır başına bir yol; "./" öneki ve "\" ayırıcı normalleştirilir.</summary>
    private static HashSet<string> ReadPathList(string listPath)
        => File.ReadAllLines(listPath)
            .Select(line => line.Trim().Replace('\\', '/'))
            .Select(line => line.StartsWith("./", StringComparison.Ordinal) ? line[2..] : line)
            .Where(line => line.Length > 0)
            .ToHashSet(StringComparer.Ordinal);

    private static void WriteTextReport(ScanResult result, TextWriter output, bool verbose)
    {
        foreach (var finding in result.Findings)
        {
            output.WriteLine(
                $"{finding.File}({finding.Line},{finding.Column}): "
                + $"{SeverityLabel(finding.Severity)} {finding.RuleId} "
                + $"[{finding.Algorithm ?? "-"}] {finding.Message}");
        }

        output.WriteLine();
        output.WriteLine(
            $"{result.FileCount} dosya tarandi, {result.Findings.Length} bulgu "
            + $"({result.Duration.TotalMilliseconds:F0} ms), kurallar: {string.Join(", ", result.RuleIds)}");

        foreach (var group in result.Findings
            .GroupBy(finding => finding.RuleId, StringComparer.Ordinal)
            .OrderBy(group => group.Key, StringComparer.Ordinal))
        {
            output.WriteLine($"  {group.Key}: {group.Count()}");
        }

        if (verbose && result.CompilationErrors.Length > 0)
        {
            output.WriteLine();
            output.WriteLine($"hedef kodda {result.CompilationErrors.Length} derleme hatasi (ilk 10):");
            foreach (var compilationError in result.CompilationErrors.Take(10))
            {
                output.WriteLine($"  {compilationError}");
            }
        }
    }

    private static string SeverityLabel(Severity severity) => severity switch
    {
        Severity.Critical => "kritik",
        Severity.High => "yuksek",
        Severity.Medium => "orta",
        Severity.Low => "dusuk",
        _ => "bilgi",
    };

    /// <summary>
    /// cbom komutu: envanter geçişini de çalıştırır ve sonucu CycloneDX 1.6
    /// CBOM belgesi olarak yazar. Ekrana varlık listesi ve kısa bir özet gider.
    /// </summary>
    private static int RunCbom(string[] args, TextWriter output, TextWriter error)
    {
        string? path = null;
        string? outPath = null;
        string? serialNumber = null;
        var format = "text";
        var quiet = false;

        for (var index = 0; index < args.Length; index++)
        {
            var argument = args[index];

            switch (argument)
            {
                case "--out" or "-o":
                    outPath = NextValue(args, ref index, argument);
                    break;

                case "--format" or "-f":
                    format = NextValue(args, ref index, argument).ToLowerInvariant();
                    break;

                case "--serial":
                    serialNumber = NextValue(args, ref index, argument);
                    break;

                case "--quiet" or "-q":
                    quiet = true;
                    break;

                default:
                    if (argument.StartsWith('-'))
                    {
                        error.WriteLine($"hata: bilinmeyen secenek: {argument}");
                        return ExitError;
                    }

                    if (path is not null)
                    {
                        error.WriteLine($"hata: birden fazla yol verildi: {path}, {argument}");
                        return ExitError;
                    }

                    path = argument;
                    break;
            }
        }

        if (path is null)
        {
            error.WriteLine("hata: taranacak klasor belirtilmedi.");
            error.WriteLine("kullanim: cryptoscan cbom <klasor> [--out cbom.json]");
            return ExitError;
        }

        if (format is not ("text" or "json"))
        {
            error.WriteLine($"hata: bilinmeyen bicim: {format} (text veya json)");
            return ExitError;
        }

        if (serialNumber is not null && !IsSerialNumber(serialNumber))
        {
            error.WriteLine($"hata: seri numarasi 'urn:uuid:...' biciminde olmali: {serialNumber}");
            return ExitError;
        }

        var result = new CryptoScanner().Scan(new ScanRequest
        {
            RootPath = path,
            CollectInventory = true,
        });

        var options = new CbomOptions { SerialNumber = serialNumber };

        if (format == "json")
        {
            output.WriteLine(CbomJsonWriter.ToJson(result, options));
        }
        else
        {
            WriteInventoryReport(result, output, listAssets: !quiet);
        }

        if (outPath is not null)
        {
            CbomJsonWriter.Write(result, outPath, options);

            if (format != "json")
            {
                output.WriteLine($"CBOM yazildi: {outPath} (CycloneDX {CbomJsonWriter.SpecVersion})");
            }
        }

        foreach (var ruleError in result.RuleErrors)
        {
            error.WriteLine($"uyari: kural hatasi: {ruleError}");
        }

        return ExitSuccess;
    }

    /// <summary>
    /// Varlık listesi ve kısa özet. Liste riskten güvene doğru sıralanır: önce
    /// klasik olarak zayıf, sonra kuantuma dayanıksız varlıklar. Özet
    /// <paramref name="listAssets"/> kapalıyken de yazılır.
    /// </summary>
    private static void WriteInventoryReport(ScanResult result, TextWriter output, bool listAssets)
    {
        var assets = result.Inventory.Assets
            .OrderBy(asset => StatusRank(asset.QuantumStatus))
            .ThenBy(asset => asset.Name, StringComparer.Ordinal)
            .ToArray();

        if (!listAssets)
        {
            // Yalnizca ozet.
        }
        else if (assets.Length == 0)
        {
            output.WriteLine("Kriptografik varlik bulunamadi.");
        }
        else
        {
            var nameWidth = assets.Max(asset => asset.Name.Length);
            var detailWidth = assets.Max(asset => Describe(asset).Length);
            var statusWidth = assets.Max(asset => CycloneDxNames.QuantumStatusLabel(asset.QuantumStatus).Length);

            foreach (var asset in assets)
            {
                var status = CycloneDxNames.QuantumStatusLabel(asset.QuantumStatus);
                var findings = asset.RelatedRuleIds.IsDefaultOrEmpty
                    ? "-"
                    : string.Join(",", asset.RelatedRuleIds);

                output.WriteLine(
                    $"{asset.Name.PadRight(nameWidth)}  "
                    + $"{Describe(asset).PadRight(detailWidth)}  "
                    + $"{status.PadRight(statusWidth)}  "
                    + $"{asset.Occurrences.Length,3} konum  {findings}");
            }

            output.WriteLine();
        }

        output.WriteLine(
            $"{result.FileCount} dosya tarandi, {result.Findings.Length} bulgu "
            + $"({result.Duration.TotalMilliseconds:F0} ms)");
        output.WriteLine(
            $"Toplam varlik: {result.Inventory.TotalCount}   "
            + $"Riskli: {result.Inventory.AtRiskCount}   "
            + $"Kuantuma dayaniksiz: {result.Inventory.QuantumVulnerableCount}");
        output.WriteLine(
            $"  (klasik olarak zayif: {result.Inventory.ClassicallyWeakCount}, "
            + $"kuantuma dayanikli: {result.Inventory.QuantumResistantCount}, "
            + $"toplam konum: {result.Inventory.OccurrenceCount})");
    }

    /// <summary>Varlığın türü ve okunabilen parametreleri: "block-cipher 256 bit PKCS7".</summary>
    private static string Describe(CryptoAsset asset)
    {
        var parts = new List<string>
        {
            asset.AssetType == CryptoAssetType.Algorithm
                ? CycloneDxNames.Primitive(asset.Primitive)
                : CycloneDxNames.MaterialType(asset.MaterialType ?? RelatedCryptoMaterialType.Unknown),
        };

        if (asset.KeySizeBits is { } keySize)
        {
            parts.Add($"{keySize.ToString(CultureInfo.InvariantCulture)} bit");
        }

        if (asset.PaddingName is { } padding)
        {
            parts.Add(padding);
        }

        if (asset.Iterations is { } iterations)
        {
            parts.Add($"{iterations.ToString(CultureInfo.InvariantCulture)} yineleme");
        }

        return string.Join(" ", parts);
    }

    private static int StatusRank(QuantumStatus status) => status switch
    {
        QuantumStatus.ClassicallyWeak => 0,
        QuantumStatus.QuantumVulnerable => 1,
        QuantumStatus.Unknown => 2,
        _ => 3,
    };

    private static bool IsSerialNumber(string value)
        => value.StartsWith("urn:uuid:", StringComparison.Ordinal)
           && Guid.TryParseExact(value["urn:uuid:".Length..], "D", out _);

    private static int RunRules(TextWriter output)
    {
        output.WriteLine("Uygulanmis kurallar:");
        foreach (var rule in RuleCatalog.CreateDefaultRules())
        {
            output.WriteLine($"  {rule.RuleId}  {rule.Title}  ({rule.DefaultSeverity})");
        }

        var pending = RuleCatalog.PlannedRuleIds
            .Where(id => !RuleCatalog.ImplementedRuleIds.Contains(id))
            .ToArray();

        if (pending.Length > 0)
        {
            output.WriteLine($"Planlanan (henuz uygulanmadi): {string.Join(", ", pending)}");
        }

        return ExitSuccess;
    }

    private static string NextValue(string[] args, ref int index, string option)
    {
        if (index + 1 >= args.Length)
        {
            throw new ArgumentException($"{option} bir deger bekliyor.");
        }

        return args[++index];
    }

    private static string Version()
        => typeof(CommandLine).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    private static void PrintUsage(TextWriter output)
    {
        output.WriteLine("cryptoscan - C# kriptografik kod analizi");
        output.WriteLine();
        output.WriteLine("kullanim:");
        output.WriteLine("  cryptoscan scan <klasor|dosya> [secenekler]");
        output.WriteLine("  cryptoscan cbom <klasor|dosya> [secenekler]");
        output.WriteLine("  cryptoscan rules");
        output.WriteLine();
        output.WriteLine("scan secenekleri:");
        output.WriteLine("  -o, --out <dosya>        bulgulari JSON olarak bu dosyaya yaz");
        output.WriteLine("  -r, --rules <CRY002,..>  yalnizca bu kurallari calistir");
        output.WriteLine("  -f, --format <text|json|github> ekran ciktisinin bicimi (varsayilan: text;");
        output.WriteLine("                           github: GitHub Actions satir ici uyarilari)");
        output.WriteLine("      --summary-out <dosya> Markdown ozet (PR yorumu / is ozeti icin)");
        output.WriteLine("      --only-files <liste> yalnizca bu dosyalardaki bulgulari raporla (satir basina bir yol,");
        output.WriteLine("                           calisma klasorune gore; tarama yine tum klasoru derler)");
        output.WriteLine("      --run-url <url>      ozetin altina calistirma baglantisi");
        output.WriteLine("      --fail-on-findings   raporlanan bulgu varsa 1 ile cik");
        output.WriteLine("      --verbose            hedef kodun derleme hatalarini da goster");
        output.WriteLine();
        output.WriteLine($"cbom secenekleri (CycloneDX {CbomJsonWriter.SpecVersion} kriptografik envanter):");
        output.WriteLine("  -o, --out <dosya>        CBOM belgesini bu dosyaya yaz");
        output.WriteLine("  -f, --format <text|json> ekran ciktisinin bicimi (varsayilan: text)");
        output.WriteLine("      --serial urn:uuid:.. belge seri numarasini sabitle (yinelenebilir cikti)");
        output.WriteLine("  -q, --quiet              varlik listesini yazdirma");
        output.WriteLine();
        output.WriteLine("ornek:");
        output.WriteLine("  cryptoscan scan ./src --out findings.json");
        output.WriteLine("  cryptoscan cbom ./src --out cbom.json");
    }
}
