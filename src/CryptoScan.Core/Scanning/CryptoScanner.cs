using System.Collections.Immutable;
using System.Diagnostics;
using CryptoScan.Core.Inventory;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules;
using Microsoft.CodeAnalysis;

namespace CryptoScan.Core.Scanning;

/// <summary>
/// Tarayıcı motoru: kaynakları tek bir Roslyn derlemesinde toplar, her dosya için
/// semantic model üretir ve kayıtlı kuralları çalıştırır.
/// </summary>
public sealed class CryptoScanner
{
    private readonly ImmutableArray<ICryptoRule> _rules;

    public CryptoScanner()
        : this(RuleCatalog.CreateDefaultRules())
    {
    }

    public CryptoScanner(IEnumerable<ICryptoRule> rules)
    {
        _rules = rules.ToImmutableArray();
    }

    /// <summary>Bu tarayıcıdaki kurallar.</summary>
    public ImmutableArray<ICryptoRule> Rules => _rules;

    /// <summary>Diskteki bir klasörü (ya da tek dosyayı) tarar.</summary>
    public ScanResult Scan(ScanRequest request, CancellationToken cancellationToken = default)
    {
        var sources = SourceFileCollector.Collect(request.RootPath, cancellationToken);
        return ScanSources(sources, request, cancellationToken);
    }

    /// <summary>Bellekteki kaynakları tarar (testler ve değerlendirme aracı için).</summary>
    public ScanResult ScanSources(
        IReadOnlyCollection<SourceFile> sources,
        ScanRequest? request = null,
        CancellationToken cancellationToken = default)
    {
        request ??= new ScanRequest { RootPath = "." };

        var activeRules = SelectRules(request.RuleIds);
        var startedAt = DateTimeOffset.Now;
        var stopwatch = Stopwatch.StartNew();

        var findings = new List<Finding>();
        var ruleErrors = ImmutableArray.CreateBuilder<string>();

        var parsed = CompilationFactory.Create(sources, cancellationToken);

        foreach (var tree in parsed.Trees)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var semanticModel = parsed.Compilation.GetSemanticModel(tree);

            foreach (var rule in activeRules)
            {
                var context = new RuleContext(
                    rule,
                    parsed.Compilation,
                    semanticModel,
                    tree.FilePath,
                    findings,
                    cancellationToken);

                try
                {
                    rule.Analyze(context);
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    // Tek bir kuralın tek bir dosyada çökmesi taramayı bitirmemeli.
                    ruleErrors.Add($"{rule.RuleId} / {tree.FilePath}: {exception.GetType().Name}: {exception.Message}");
                }
            }
        }

        var compilationErrors = request.CollectCompilationDiagnostics
            ? CollectCompilationErrors(parsed.Compilation, cancellationToken)
            : ImmutableArray<string>.Empty;

        var orderedFindings = findings
            .OrderBy(finding => finding.File, StringComparer.Ordinal)
            .ThenBy(finding => finding.Line)
            .ThenBy(finding => finding.Column)
            .ThenBy(finding => finding.RuleId, StringComparer.Ordinal)
            .ToImmutableArray();

        // Envanter ayrı bir geçiştir: kurallardan sonra, aynı derleme ve aynı
        // semantic model'ler üzerinde çalışır. Bulguları yalnızca varlıklarla
        // eşleştirmek için okur, değiştirmez.
        var inventory = request.CollectInventory
            ? CryptoInventoryCollector.Collect(
                parsed.Compilation,
                parsed.Trees,
                orderedFindings,
                cancellationToken)
            : CryptoInventory.Empty;

        var llmCandidates = request.LlmCandidates is { } llmOptions
            ? Llm.CandidateCollector.Collect(
                parsed.Compilation,
                parsed.Trees,
                orderedFindings,
                llmOptions,
                cancellationToken)
            : ImmutableArray<Llm.LlmCandidate>.Empty;

        stopwatch.Stop();

        return new ScanResult
        {
            Root = request.RootPath,
            Findings = orderedFindings,
            FileCount = sources.Count,
            RuleIds = activeRules.Select(rule => rule.RuleId).ToImmutableArray(),
            StartedAt = startedAt,
            Duration = stopwatch.Elapsed,
            CompilationErrors = compilationErrors,
            RuleErrors = ruleErrors.ToImmutable(),
            Inventory = inventory,
            LlmCandidates = llmCandidates,
        };
    }

    private ImmutableArray<ICryptoRule> SelectRules(ImmutableArray<string> ruleIds)
    {
        if (ruleIds.IsDefaultOrEmpty)
        {
            return _rules;
        }

        var wanted = ruleIds.ToImmutableHashSet(StringComparer.OrdinalIgnoreCase);
        return _rules.Where(rule => wanted.Contains(rule.RuleId)).ToImmutableArray();
    }

    private static ImmutableArray<string> CollectCompilationErrors(
        Compilation compilation,
        CancellationToken cancellationToken)
        => compilation
            .GetDiagnostics(cancellationToken)
            .Where(diagnostic => diagnostic.Severity == DiagnosticSeverity.Error)
            .Select(diagnostic => diagnostic.ToString())
            .ToImmutableArray();
}
