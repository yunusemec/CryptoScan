using System.Collections.Immutable;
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

        for (var index = 0; index < args.Length; index++)
        {
            var argument = args[index];

            switch (argument)
            {
                case "--out" or "-o":
                    outPath = NextValue(args, ref index, argument);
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

        if (format is not ("text" or "json"))
        {
            error.WriteLine($"hata: bilinmeyen bicim: {format} (text veya json)");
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

        if (format == "json")
        {
            output.WriteLine(FindingsJsonWriter.ToJson(result));
        }
        else
        {
            WriteTextReport(result, output, verbose);
        }

        if (outPath is not null)
        {
            FindingsJsonWriter.Write(result, outPath);
            if (format != "json")
            {
                output.WriteLine($"JSON yazildi: {outPath}");
            }
        }

        foreach (var ruleError in result.RuleErrors)
        {
            error.WriteLine($"uyari: kural hatasi: {ruleError}");
        }

        return failOnFindings && result.Findings.Length > 0 ? ExitFindings : ExitSuccess;
    }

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
        output.WriteLine("  cryptoscan rules");
        output.WriteLine();
        output.WriteLine("secenekler:");
        output.WriteLine("  -o, --out <dosya>        bulgulari JSON olarak bu dosyaya yaz");
        output.WriteLine("  -r, --rules <CRY002,..>  yalnizca bu kurallari calistir");
        output.WriteLine("  -f, --format <text|json> ekran ciktisinin bicimi (varsayilan: text)");
        output.WriteLine("      --fail-on-findings   bulgu varsa 1 ile cik");
        output.WriteLine("      --verbose            hedef kodun derleme hatalarini da goster");
        output.WriteLine();
        output.WriteLine("ornek:");
        output.WriteLine("  cryptoscan scan ./src --out findings.json");
    }
}
