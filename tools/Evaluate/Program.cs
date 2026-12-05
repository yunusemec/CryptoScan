using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using System.Text.Json;
using CryptoScan.Core.Rules;
using CryptoScan.Core.Scanning;
using CryptoScan.Evaluate;

try
{
    Console.OutputEncoding = Encoding.UTF8;
}
catch (IOException)
{
    // Çıktı yönlendirilmişse sorun değil.
}

var corpusPath = (string?)null;
var jsonPath = (string?)null;
var showDetails = true;
var failOnMismatch = false;
double? minF1 = null;
var ruleFilter = new List<string>();

for (var index = 0; index < args.Length; index++)
{
    var argument = args[index];

    switch (argument)
    {
        case "--json":
            jsonPath = Next(args, ref index, argument);
            break;

        case "--rules" or "-r":
            ruleFilter.AddRange(Next(args, ref index, argument)
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
            break;

        case "--no-details":
            showDetails = false;
            break;

        case "--fail-on-mismatch":
            failOnMismatch = true;
            break;

        // CI gerileme kapısı: toplam F1 bu eşiğin altına düşerse 1 ile çık.
        case "--min-f1":
            minF1 = double.Parse(Next(args, ref index, argument), CultureInfo.InvariantCulture);
            break;

        case "--help" or "-h":
            PrintUsage();
            return 0;

        default:
            if (argument.StartsWith('-'))
            {
                Console.Error.WriteLine($"hata: bilinmeyen secenek: {argument}");
                return 2;
            }

            corpusPath = argument;
            break;
    }
}

corpusPath ??= LocateCorpus();

if (corpusPath is null)
{
    Console.Error.WriteLine("hata: corpus klasoru bulunamadi. Yolu arguman olarak verin:");
    Console.Error.WriteLine("  dotnet run --project tools/Evaluate -- tests/Corpus");
    return 2;
}

if (!Directory.Exists(corpusPath))
{
    Console.Error.WriteLine($"hata: corpus klasoru yok: {corpusPath}");
    return 2;
}

var sources = SourceFileCollector.Collect(corpusPath);
if (sources.Length == 0)
{
    Console.Error.WriteLine($"hata: {corpusPath} altinda .cs dosyasi yok.");
    return 2;
}

var expectations = sources
    .Select(source => LabelParser.Parse(source.DisplayPath, source.Text))
    .ToArray();

var scanner = new CryptoScanner();
var scanResult = scanner.ScanSources(sources, new ScanRequest
{
    RootPath = corpusPath,
    RuleIds = ruleFilter.ToImmutableArray(),
});

var report = Scorer.Evaluate(expectations, scanResult, scanResult.RuleIds);

PrintReport(corpusPath, report, scanResult, showDetails);

if (jsonPath is not null)
{
    WriteJson(jsonPath, corpusPath, report);
    Console.WriteLine($"JSON yazildi: {jsonPath}");
}

if (minF1 is double threshold && (report.Total.F1 ?? 0) < threshold)
{
    Console.Error.WriteLine($"hata: toplam F1 {report.Total.F1 ?? 0:0.000} < esik {threshold:0.000}");
    return 1;
}

return failOnMismatch && report.Total.FalsePositives + report.Total.FalseNegatives > 0 ? 1 : 0;

static string Next(string[] args, ref int index, string option)
{
    if (index + 1 >= args.Length)
    {
        throw new ArgumentException($"{option} bir deger bekliyor.");
    }

    return args[++index];
}

// CryptoScan.sln dosyasini yukari dogru arayarak tests/Corpus yolunu bulur.
static string? LocateCorpus()
{
    var directory = new DirectoryInfo(Directory.GetCurrentDirectory());

    while (directory is not null)
    {
        if (directory.GetFiles("CryptoScan.sln").Length > 0)
        {
            var candidate = Path.Combine(directory.FullName, "tests", "Corpus");
            return Directory.Exists(candidate) ? candidate : null;
        }

        directory = directory.Parent;
    }

    return null;
}

static void PrintReport(string corpusPath, EvaluationReport report, ScanResult scanResult, bool showDetails)
{
    var culture = CultureInfo.InvariantCulture;

    Console.WriteLine($"Corpus: {corpusPath}");
    Console.WriteLine(
        $"Dosya: {report.FileCount}   Etiket: {report.LabelCount}   "
        + $"Temiz dosya: {report.CleanFileCount}   Bulgu: {scanResult.Findings.Length}");
    Console.WriteLine($"Olculen kurallar: {string.Join(", ", scanResult.RuleIds)}");
    Console.WriteLine("Esleme olcutu: ayni dosya + ayni kural + ayni satir");
    Console.WriteLine();

    const string header = "Kural    Beklenen  Bulunan    TP    FP    FN   Kesinlik  Duyarlilik      F1";
    Console.WriteLine(header);
    Console.WriteLine(new string('-', header.Length));

    foreach (var score in report.Scores)
    {
        Console.WriteLine(FormatRow(score, culture));
    }

    Console.WriteLine(new string('-', header.Length));
    Console.WriteLine(FormatRow(report.Total, culture));

    if (report.UnmeasuredLabelCounts.Count > 0)
    {
        var pending = report.UnmeasuredLabelCounts.Select(pair => $"{pair.Key}={pair.Value}");
        Console.WriteLine();
        Console.WriteLine($"Olculmedi (kural henuz uygulanmadi): {string.Join(", ", pending)}");
    }

    if (showDetails && report.Total.FalseNegativeDetails.Count > 0)
    {
        Console.WriteLine();
        Console.WriteLine($"Kacirilanlar (FN, {report.Total.FalseNegativeDetails.Count}):");
        foreach (var detail in report.Total.FalseNegativeDetails)
        {
            Console.WriteLine($"  {detail}");
        }
    }

    if (showDetails && report.Total.FalsePositiveDetails.Count > 0)
    {
        Console.WriteLine();
        Console.WriteLine($"Yanlis pozitifler (FP, {report.Total.FalsePositiveDetails.Count}):");
        foreach (var detail in report.Total.FalsePositiveDetails)
        {
            Console.WriteLine($"  {detail}");
        }
    }

    if (report.CorpusProblems.Count > 0)
    {
        Console.WriteLine();
        Console.WriteLine("Corpus etiketlerinde tutarsizlik (bildirim, duzeltilmedi):");
        foreach (var problem in report.CorpusProblems)
        {
            Console.WriteLine($"  {problem}");
        }
    }

    if (scanResult.RuleErrors.Length > 0)
    {
        Console.WriteLine();
        Console.WriteLine("Kural hatalari:");
        foreach (var ruleError in scanResult.RuleErrors)
        {
            Console.WriteLine($"  {ruleError}");
        }
    }
}

static string FormatRow(RuleScore score, CultureInfo culture)
    => string.Format(
        culture,
        "{0,-8}{1,9}{2,9}{3,6}{4,6}{5,6}{6,11}{7,12}{8,8}",
        score.RuleId,
        score.Expected,
        score.Reported,
        score.TruePositives,
        score.FalsePositives,
        score.FalseNegatives,
        Ratio(score.Precision, culture),
        Ratio(score.Recall, culture),
        Ratio(score.F1, culture));

static string Ratio(double? value, CultureInfo culture)
    => value is null ? "-" : value.Value.ToString("F3", culture);

static void WriteJson(string path, string corpusPath, EvaluationReport report)
{
    var payload = new
    {
        schema = "cryptoscan/evaluation/1",
        corpus = corpusPath,
        fileCount = report.FileCount,
        labelCount = report.LabelCount,
        cleanFileCount = report.CleanFileCount,
        match = "file+rule+line",
        rules = report.Scores.Select(score => new
        {
            ruleId = score.RuleId,
            expected = score.Expected,
            reported = score.Reported,
            truePositives = score.TruePositives,
            falsePositives = score.FalsePositives,
            falseNegatives = score.FalseNegatives,
            precision = score.Precision,
            recall = score.Recall,
            f1 = score.F1,
            falsePositiveDetails = score.FalsePositiveDetails,
            falseNegativeDetails = score.FalseNegativeDetails,
        }),
        total = new
        {
            truePositives = report.Total.TruePositives,
            falsePositives = report.Total.FalsePositives,
            falseNegatives = report.Total.FalseNegatives,
            precision = report.Total.Precision,
            recall = report.Total.Recall,
            f1 = report.Total.F1,
        },
        unmeasuredLabels = report.UnmeasuredLabelCounts,
        corpusProblems = report.CorpusProblems,
    };

    var directory = Path.GetDirectoryName(Path.GetFullPath(path));
    if (!string.IsNullOrEmpty(directory))
    {
        Directory.CreateDirectory(directory);
    }

    File.WriteAllText(path, JsonSerializer.Serialize(payload, new JsonSerializerOptions
    {
        WriteIndented = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    }) + Environment.NewLine);
}

static void PrintUsage()
{
    Console.WriteLine("Evaluate - corpus uzerinde kural dogrulugu olcumu");
    Console.WriteLine();
    Console.WriteLine("kullanim:");
    Console.WriteLine("  dotnet run --project tools/Evaluate -- [corpus-yolu] [secenekler]");
    Console.WriteLine();
    Console.WriteLine("secenekler:");
    Console.WriteLine("  -r, --rules <CRY002,..>  yalnizca bu kurallari olc");
    Console.WriteLine("      --json <dosya>       sonucu JSON olarak da yaz");
    Console.WriteLine("      --no-details         FP/FN listesini yazdirma");
    Console.WriteLine("      --fail-on-mismatch   FP veya FN varsa 1 ile cik");
    Console.WriteLine("      --min-f1 <esik>      toplam F1 esigin altindaysa 1 ile cik");
    Console.WriteLine();
    Console.WriteLine("Corpus yolu verilmezse CryptoScan.sln yukari dogru aranir ve tests/Corpus kullanilir.");
    Console.WriteLine($"Uygulanmis kurallar: {string.Join(", ", RuleCatalog.ImplementedRuleIds)}");
}
