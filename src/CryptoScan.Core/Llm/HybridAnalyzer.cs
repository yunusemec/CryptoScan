using System.Collections.Immutable;
using System.Diagnostics;
using CryptoScan.Core.Model;

namespace CryptoScan.Core.Llm;

/// <summary>Bir adayın LLM kararı ve katmanın ne yaptığı.</summary>
public sealed record LlmDecision(
    LlmCandidate Candidate,
    LlmVerdict Verdict,
    string Action,
    TimeSpan Elapsed,
    bool FromCache);

/// <summary>Hibrit sonucun özeti.</summary>
public sealed record HybridResult(
    ImmutableArray<Finding> Findings,
    ImmutableArray<LlmDecision> Decisions)
{
    public int Added => Decisions.Count(decision => decision.Action == HybridAnalyzer.ActionAdded);

    public int Removed => Decisions.Count(decision => decision.Action == HybridAnalyzer.ActionRemoved);
}

/// <summary>
/// Kural bulgularını LLM kararlarıyla birleştirir (M4, K-33):
/// <list type="bullet">
///   <item>CRY004 adayı "security" ise CRY004 bulgusu eklenir.</item>
///   <item>CRY003 bulgusu "not_secret" ise düşürülür.</item>
///   <item>"unclear" ya da çözülemeyen yanıt hiçbir şeyi değiştirmez: katman kararsız
///   kaldığında kural tabanlı sonuç geçerlidir.</item>
/// </list>
/// </summary>
public static class HybridAnalyzer
{
    public const string ActionAdded = "added";
    public const string ActionRemoved = "removed";
    public const string ActionKept = "kept";

    public static async Task<HybridResult> RunAsync(
        ImmutableArray<Finding> ruleFindings,
        ImmutableArray<LlmCandidate> candidates,
        ILlmClient client,
        IProgress<(int Done, int Total)>? progress = null,
        CancellationToken cancellationToken = default)
    {
        var findings = ruleFindings.ToList();
        var decisions = ImmutableArray.CreateBuilder<LlmDecision>(candidates.Length);
        var caching = client as CachingLlmClient;

        for (var index = 0; index < candidates.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var candidate = candidates[index];
            var hitsBefore = caching?.Hits ?? 0;
            var stopwatch = Stopwatch.StartNew();

            var raw = await client.CompleteAsync(LlmPrompts.For(candidate), cancellationToken);
            var verdict = LlmVerdict.Parse(raw, LlmPrompts.LabelsFor(candidate.Question));
            stopwatch.Stop();

            var action = Apply(findings, candidate, verdict);
            decisions.Add(new LlmDecision(candidate, verdict, action, stopwatch.Elapsed, (caching?.Hits ?? 0) > hitsBefore));
            progress?.Report((index + 1, candidates.Length));
        }

        var ordered = findings
            .OrderBy(finding => finding.File, StringComparer.Ordinal)
            .ThenBy(finding => finding.Line)
            .ThenBy(finding => finding.Column)
            .ThenBy(finding => finding.RuleId, StringComparer.Ordinal)
            .ToImmutableArray();

        return new HybridResult(ordered, decisions.ToImmutable());
    }

    private static string Apply(List<Finding> findings, LlmCandidate candidate, LlmVerdict verdict)
    {
        switch (candidate.Question)
        {
            case LlmQuestion.WeakRandomPurpose when verdict.Label == "security":
                findings.Add(new Finding
                {
                    RuleId = "CRY004",
                    File = candidate.File,
                    Line = candidate.Line,
                    Column = candidate.Column,
                    Severity = Severity.High,
                    Message = "System.Random çıktısı güvenlik amaçlı bir değerde kullanılıyor gibi görünüyor "
                              + $"(LLM: {verdict.Reason}). RandomNumberGenerator.GetBytes/Fill (sayı için GetInt32) kullanın.",
                    Algorithm = "System.Random",
                });
                return ActionAdded;

            case LlmQuestion.SecretVerification when verdict.Label == "not_secret":
                var removed = findings.RemoveAll(finding =>
                    finding.RuleId == "CRY003" && finding.File == candidate.File && finding.Line == candidate.Line);
                return removed > 0 ? ActionRemoved : ActionKept;

            default:
                return ActionKept;
        }
    }
}
