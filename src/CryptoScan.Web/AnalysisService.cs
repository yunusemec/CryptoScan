using System.Collections.Immutable;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using CryptoScan.Core.Llm;
using CryptoScan.Core.Llm.Fix;
using CryptoScan.Core.Model;
using CryptoScan.Core.Output;
using CryptoScan.Core.Scanning;
using Microsoft.CodeAnalysis.CSharp;

namespace CryptoScan.Web;

public sealed record ScanInput(List<UploadedFile>? Files, string? ZipBase64, bool Hybrid);

public sealed record FindingRef(string RuleId, string File, int Line, int Column);

public sealed record FixInput(List<UploadedFile>? Files, FindingRef? Finding);

public sealed record FindingDto(
    int Id,
    string RuleId,
    string File,
    int Line,
    int Column,
    string Severity,
    string Message,
    string? Algorithm,
    IReadOnlyList<int>? RelatedLines,
    string Source,
    bool Fixable,
    string? FixNote);

public sealed record AssetDto(
    string Name,
    string Kind,
    string QuantumStatus,
    bool AtRisk,
    IReadOnlyList<string> RelatedRules,
    IReadOnlyList<string> Locations);

public sealed record DecisionDto(string Question, string File, int Line, string Subject, string Label, string Reason, string Action);

public sealed record ScanResponse(
    int FileCount,
    long DurationMs,
    bool Hybrid,
    string? LlmModel,
    IReadOnlyList<FindingDto> Findings,
    IReadOnlyDictionary<string, int> ByRule,
    IReadOnlyList<AssetDto> Assets,
    object InventorySummary,
    IReadOnlyList<DecisionDto> Decisions,
    IReadOnlyList<UploadedFile> Files,
    string FindingsJson,
    string CbomJson,
    IReadOnlyList<string> CompilationNotes);

public sealed record FixResponse(
    string Status,
    bool PassedChecks,
    string Verdict,
    string Detail,
    string Explanation,
    string OriginalMember,
    string? ProposedMember,
    int MemberStartLine,
    IReadOnlyList<string> CoveredRules,
    string Model,
    double Seconds);

public sealed record LlmStatus(bool Available, string? Endpoint, string? HybridModel, string? FixModel, string Message);

/// <summary>
/// Web arayüzünün işi: tarama (kurallar + envanter, isteğe bağlı hibrit LLM) ve tek bulgu
/// için düzeltme önerisi. Ölçümdeki bileşenlerin aynıları kullanılır (CryptoScanner,
/// HybridAnalyzer, FixSuggester, FixVerifier + IvFlowCheck); öneriler taslaktır (K-37).
/// </summary>
public sealed class AnalysisService
{
    /// <summary>4 GB GPU'da aynı anda tek model isteği (K-33).</summary>
    private static readonly SemaphoreSlim LlmGate = new(1, 1);

    private readonly WebSettings _settings;
    private readonly Func<LlmOptions, ILlmClient> _clientFactory;
    private readonly HttpClient _probe = new() { Timeout = TimeSpan.FromSeconds(3) };

    public AnalysisService(WebSettings settings, Func<LlmOptions, ILlmClient>? clientFactory = null)
    {
        _settings = settings;
        _clientFactory = clientFactory ?? (options => new OllamaClient(options));
    }

    /// <summary>Ollama ayakta mı ve iki model yüklü mü?</summary>
    public async Task<LlmStatus> LlmStatusAsync(CancellationToken cancellationToken)
    {
        if (_settings.HybridOptions is not { } hybrid || _settings.FixOptions is not { } fix)
        {
            return new LlmStatus(false, null, null, null, _settings.LlmConfigError ?? "LLM ayarı yok.");
        }

        try
        {
            var tags = await _probe.GetStringAsync(hybrid.Endpoint.TrimEnd('/') + "/api/tags", cancellationToken);
            using var document = JsonDocument.Parse(tags);
            var models = document.RootElement.GetProperty("models").EnumerateArray()
                .Select(model => model.GetProperty("name").GetString())
                .ToHashSet(StringComparer.Ordinal);
            var missing = new[] { hybrid.Model, fix.Model }.Where(model => !models.Contains(model)).Distinct().ToArray();
            return missing.Length == 0
                ? new LlmStatus(true, hybrid.Endpoint, hybrid.Model, fix.Model, "Yerel model hazır.")
                : new LlmStatus(false, hybrid.Endpoint, hybrid.Model, fix.Model,
                    $"Ollama çalışıyor ama model eksik: {string.Join(", ", missing)} (ollama pull ile indirin).");
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or JsonException or KeyNotFoundException)
        {
            return new LlmStatus(false, hybrid.Endpoint, hybrid.Model, fix.Model,
                $"Ollama'ya ulaşılamadı ({hybrid.Endpoint}). Tarama ve CBOM çalışır; LLM özellikleri kapalı.");
        }
    }

    public IReadOnlyList<UploadedFile> Samples()
    {
        if (_settings.SamplesPath is not { } folder)
        {
            return Array.Empty<UploadedFile>();
        }

        return SourceFileCollector.Collect(folder)
            .Select(source => new UploadedFile(source.DisplayPath, source.Text))
            .ToArray();
    }

    public async Task<ScanResponse> ScanAsync(ScanInput input, CancellationToken cancellationToken)
    {
        var sources = string.IsNullOrEmpty(input.ZipBase64)
            ? SourceInput.FromFiles(input.Files)
            : SourceInput.FromZip(input.ZipBase64);

        var stopwatch = Stopwatch.StartNew();
        var hybridOptions = input.Hybrid
            ? _settings.HybridOptions ?? throw new InputException(_settings.LlmConfigError ?? "LLM ayarı yok.")
            : null;

        var result = new CryptoScanner().ScanSources(sources, new ScanRequest
        {
            RootPath = ".",
            CollectInventory = true,
            CollectCompilationDiagnostics = false,
            LlmCandidates = hybridOptions,
        });

        var ruleFindings = result.Findings.ToHashSet();
        var decisions = new List<DecisionDto>();
        if (hybridOptions is not null)
        {
            var client = CachedClient(hybridOptions, fix: false);
            await LlmGate.WaitAsync(cancellationToken);
            try
            {
                var hybrid = await HybridAnalyzer.RunAsync(result.Findings, result.LlmCandidates, client, cancellationToken: cancellationToken);
                result = result with { Findings = hybrid.Findings };
                decisions.AddRange(hybrid.Decisions.Select(decision => new DecisionDto(
                    decision.Candidate.Question == LlmQuestion.WeakRandomPurpose ? "CRY004 adayı: güvenlik amaçlı mı?" : "CRY003 doğrulama: gerçekten sır mı?",
                    decision.Candidate.File,
                    decision.Candidate.Line,
                    decision.Candidate.Subject,
                    decision.Verdict.Label,
                    decision.Verdict.Reason,
                    decision.Action)));
            }
            catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
            {
                throw new InputException($"Yerel modele ulaşılamadı: {exception.Message}");
            }
            finally
            {
                LlmGate.Release();
            }
        }

        stopwatch.Stop();

        var trees = sources.ToDictionary(
            source => source.DisplayPath,
            source => CSharpSyntaxTree.ParseText(source.Text, path: source.DisplayPath, cancellationToken: cancellationToken));

        var findings = result.Findings.Select((finding, index) =>
        {
            var fromRules = ruleFindings.Contains(finding);
            var (fixable, note) = FixabilityOf(finding, fromRules, trees);
            return new FindingDto(
                index,
                finding.RuleId,
                finding.File,
                finding.Line,
                finding.Column,
                CycloneDxNames.Severity(finding.Severity),
                finding.Message,
                finding.Algorithm,
                finding.RelatedLines,
                fromRules ? "kural" : "LLM",
                fixable,
                note);
        }).ToArray();

        var assets = result.Inventory.Assets
            .OrderBy(asset => asset.QuantumStatus switch
            {
                QuantumStatus.ClassicallyWeak => 0,
                QuantumStatus.QuantumVulnerable => 1,
                QuantumStatus.Unknown => 2,
                _ => 3,
            })
            .ThenBy(asset => asset.Name, StringComparer.Ordinal)
            .Select(asset => new AssetDto(
                asset.Name,
                Describe(asset),
                CycloneDxNames.QuantumStatusLabel(asset.QuantumStatus),
                asset.AtRisk,
                asset.RelatedRuleIds.IsDefaultOrEmpty ? Array.Empty<string>() : asset.RelatedRuleIds.ToArray(),
                asset.Occurrences.Select(occurrence => $"{occurrence.File}:{occurrence.Line}").Distinct().ToArray()))
            .ToArray();

        var inventory = result.Inventory;
        return new ScanResponse(
            result.FileCount,
            stopwatch.ElapsedMilliseconds,
            hybridOptions is not null,
            hybridOptions?.Model,
            findings,
            result.Findings.GroupBy(finding => finding.RuleId, StringComparer.Ordinal)
                .OrderBy(group => group.Key, StringComparer.Ordinal)
                .ToDictionary(group => group.Key, group => group.Count()),
            assets,
            new
            {
                total = inventory.TotalCount,
                atRisk = inventory.AtRiskCount,
                quantumVulnerable = inventory.QuantumVulnerableCount,
                classicallyWeak = inventory.ClassicallyWeakCount,
                quantumResistant = inventory.QuantumResistantCount,
            },
            decisions,
            sources.Select(source => new UploadedFile(source.DisplayPath, source.Text)).ToArray(),
            FindingsJsonWriter.ToJson(result),
            CbomJsonWriter.ToJson(result),
            result.RuleErrors.ToArray());
    }

    /// <summary>
    /// Tek bulgu için düzeltme önerisi. Aynı üyedeki öteki kural bulguları da birlikte
    /// düzeltilir (ölçümdeki gibi tek istek). Öneri <see cref="FixVerifier"/> ve M5
    /// <see cref="IvFlowCheck"/> ile denetlenir; geçse bile taslaktır.
    /// </summary>
    public async Task<FixResponse> FixAsync(FixInput input, CancellationToken cancellationToken)
    {
        if (input.Finding is not { } wanted)
        {
            throw new InputException("Düzeltilecek bulgu belirtilmedi.");
        }

        var options = _settings.FixOptions ?? throw new InputException(_settings.LlmConfigError ?? "LLM ayarı yok.");
        var sources = SourceInput.FromFiles(input.Files);
        var verifier = new FixVerifier(sources);

        var finding = verifier.Baseline.Findings.FirstOrDefault(candidate =>
            candidate.RuleId == wanted.RuleId && candidate.File == wanted.File
            && candidate.Line == wanted.Line && candidate.Column == wanted.Column)
            ?? throw new InputException("Bulgu kural taramasında bulunamadı (LLM'in eklediği bulgular için düzeltme önerilmiyor).");

        var source = sources.First(candidate => candidate.DisplayPath == finding.File);
        var tree = CSharpSyntaxTree.ParseText(source.Text, path: source.DisplayPath, cancellationToken: cancellationToken);
        var targets = verifier.Baseline.Findings
            .Where(candidate => candidate.File == finding.File)
            .Select(candidate => FixSuggester.Target(tree, candidate, cancellationToken))
            .OfType<FixTarget>();
        var target = FixSuggester.Combine(targets).FirstOrDefault(candidate => candidate.Findings.Contains(finding))
            ?? throw new InputException(FixSuggester.FixableRules.Contains(finding.RuleId)
                ? $"Bulgu bir üyenin içinde değil ya da üye {FixSuggester.MaxMemberLines} satırdan uzun."
                : "CRY005 için otomatik düzeltme yok (.NET 8'de kuantum sonrası API'si yok); CBOM'daki geçiş listesine bakın.");

        var client = CachedClient(options, fix: true);
        var stopwatch = Stopwatch.StartNew();
        string? raw;
        await LlmGate.WaitAsync(cancellationToken);
        try
        {
            raw = await client.CompleteAsync(FixSuggester.Request(target), cancellationToken);
        }
        catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException)
        {
            throw new InputException($"Yerel modele ulaşılamadı: {exception.Message}");
        }
        finally
        {
            LlmGate.Release();
        }

        var proposal = FixSuggester.Parse(raw);
        var verification = verifier.Verify(target, proposal);
        stopwatch.Stop();

        return new FixResponse(
            verification.Status.ToString(),
            verification.Status == FixStatus.Fixed,
            Verdict(verification.Status),
            verification.Detail,
            proposal?.Explanation ?? string.Empty,
            LeadingIndent(source.Text, target.MemberStartLine) + target.MemberText.Replace("\r\n", "\n"),
            proposal?.Code,
            target.MemberStartLine,
            target.Findings.Select(f => $"{f.RuleId} (satır {f.Line.ToString(CultureInfo.InvariantCulture)})").ToArray(),
            options.Model,
            Math.Round(stopwatch.Elapsed.TotalSeconds, 1));
    }

    public static string Verdict(FixStatus status) => status switch
    {
        FixStatus.Fixed => "Otomatik denetimi geçti: dosya derleniyor, bulgu kayboldu, üyede yeni bulgu yok. Anlamsal doğruluk denetlenmedi; taslak olarak gözden geçirin.",
        FixStatus.NoProposal => "Model yanıt vermedi ya da yanıt çözülemedi.",
        FixStatus.NotAMember => "Öneri tek bir C# üyesi olarak ayrıştırılamadı.",
        FixStatus.CompileError => "Öneri derleme hatası getiriyor.",
        FixStatus.StillReported => "Öneriden sonra bulgu hâlâ bildiriliyor.",
        FixStatus.NewFinding => "Öneri yeni bir kriptografik bulgu getiriyor.",
        FixStatus.IvMisuse => "IV veri akışı hatalı (M5): öneri şifreli veriyi çözülemez ya da öngörülebilir bırakıyor.",
        _ => status.ToString(),
    };

    /// <summary>Üye metni ilk satırın girintisi olmadan başlar; görünümde diğer satırlarla hizalansın diye eklenir.</summary>
    private static string LeadingIndent(string text, int line)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n');
        if (line < 1 || line > lines.Length)
        {
            return string.Empty;
        }

        var source = lines[line - 1];
        return source[..(source.Length - source.TrimStart().Length)];
    }

    private ILlmClient CachedClient(LlmOptions options, bool fix)
    {
        // Önbellek anahtarı Evaluate ile aynı biçimde: aynı ayarla ölçümde sorulmuş bir istem yeniden sorulmaz.
        var settingsKey = $"t={options.Temperature};s={options.Seed};c={options.NumCtx};think={options.Think}";
        if (fix)
        {
            settingsKey += $";fix={FixSuggester.Version}";
        }

        return new CachingLlmClient(_clientFactory(options), _settings.CachePath, settingsKey);
    }

    private static (bool Fixable, string? Note) FixabilityOf(
        Finding finding,
        bool fromRules,
        IReadOnlyDictionary<string, Microsoft.CodeAnalysis.SyntaxTree> trees)
    {
        if (!fromRules)
        {
            return (false, "LLM'in eklediği bulgu; düzeltme önerisi yalnızca kural bulgularında.");
        }

        if (!FixSuggester.FixableRules.Contains(finding.RuleId))
        {
            return (false, "Kuantum sonrası geçiş için .NET 8'de API yok; CBOM envanterine göre planlanır.");
        }

        return FixSuggester.Target(trees[finding.File], finding) is null
            ? (false, $"Bulgu bir üyenin içinde değil ya da üye {FixSuggester.MaxMemberLines} satırdan uzun.")
            : (true, null);
    }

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

        if (asset.ModeName is { } mode)
        {
            parts.Add(mode);
        }

        if (asset.PaddingName is { } padding)
        {
            parts.Add(padding);
        }

        return string.Join(" ", parts);
    }
}
