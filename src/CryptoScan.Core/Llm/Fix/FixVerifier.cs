using System.Collections.Immutable;
using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;
using Microsoft.CodeAnalysis.CSharp;

namespace CryptoScan.Core.Llm.Fix;

/// <summary>Doğrulama sonucu (K-37 ölçütü).</summary>
public enum FixStatus
{
    /// <summary>Derleniyor, bulgu kayboldu, üyede yeni bulgu yok.</summary>
    Fixed,

    /// <summary>Model yanıt vermedi ya da yanıt çözülemedi.</summary>
    NoProposal,

    /// <summary>Önerilen kod tek bir C# üyesi olarak ayrıştırılamadı.</summary>
    NotAMember,

    /// <summary>Dosyada yeni derleme hatası çıktı.</summary>
    CompileError,

    /// <summary>Aynı kural üyede hâlâ bildiriliyor.</summary>
    StillReported,

    /// <summary>Üyede başka bir kuraldan yeni bulgu çıktı.</summary>
    NewFinding,

    /// <summary>Derleniyor ve bulgu kayboldu, ama IV veri akışı hatalı (M5, <see cref="IvFlowCheck"/>).</summary>
    IvMisuse,
}

public sealed record FixVerification(FixStatus Status, string Detail, string NewSourceText);

/// <summary>
/// Önerilen düzeltmeyi kaynağa uygular, tüm kümeyi yeniden derleyip tarar ve üç şeye bakar:
/// (1) dosyada yeni derleme hatası yok, (2) bulgunun kuralı düzeltilen üyede artık
/// bildirilmiyor, (3) üyede başka bir kuraldan yeni bulgu yok. Anlamsal eşdeğerlik
/// bu ölçütle sınanmaz; ayrıca elle örneklem incelemesi gerekir (K-37).
/// </summary>
public sealed class FixVerifier
{
    private readonly IReadOnlyList<SourceFile> _sources;
    private readonly ScanResult _baseline;
    private readonly CryptoScanner _scanner = new();

    public FixVerifier(IReadOnlyList<SourceFile> sources)
    {
        _sources = sources;
        _baseline = Scan(sources);
    }

    public ScanResult Baseline => _baseline;

    public FixVerification Verify(FixTarget target, FixProposal? proposal)
    {
        var finding = target.Finding;
        var original = _sources.First(source => source.DisplayPath == finding.File);

        if (proposal is null)
        {
            return new FixVerification(FixStatus.NoProposal, "yanıt yok ya da çözülemedi", original.Text);
        }

        var member = SyntaxFactory.ParseMemberDeclaration(proposal.Code);
        if (member is null || member.ContainsDiagnostics || member.FullSpan.Length < proposal.Code.Trim().Length)
        {
            return new FixVerification(FixStatus.NotAMember, "tek bir üye olarak ayrıştırılamadı", original.Text);
        }

        var code = proposal.Code.Trim().Replace("\r\n", "\n");
        var text = original.Text.Replace("\r\n", "\n");
        var span = target.MemberSpan;

        // Aralık özgün (CRLF olabilen) metne göre; LF metindeki başlangıç, öncesindeki '\r' sayısı kadar kayar.
        var memberText = target.MemberText.Replace("\r\n", "\n");
        var start = span.Start - original.Text.AsSpan(0, span.Start).Count('\r');
        if (start < 0 || start + memberText.Length > text.Length
            || !text.AsSpan(start, memberText.Length).SequenceEqual(memberText))
        {
            return new FixVerification(FixStatus.NotAMember, "üye kaynakta bulunamadı", original.Text);
        }

        var newText = string.Concat(text.AsSpan(0, start), code, text.AsSpan(start + memberText.Length));
        var newSources = _sources.Select(source => source.DisplayPath == finding.File ? source with { Text = newText } : source).ToArray();
        var result = Scan(newSources);

        var errorsBefore = ErrorsIn(_baseline, finding.File);
        var errorsAfter = ErrorsIn(result, finding.File);
        if (NewErrors(errorsBefore, errorsAfter) is { } newError)
        {
            return new FixVerification(FixStatus.CompileError, newError, newText);
        }

        var firstLine = target.MemberStartLine;
        var oldLast = firstLine + memberText.Count(c => c == '\n');
        var newLast = firstLine + code.Count(c => c == '\n');

        var after = result.Findings.Where(f => f.File == finding.File && f.Line >= firstLine && f.Line <= newLast).ToArray();
        var before = _baseline.Findings.Where(f => f.File == finding.File && f.Line >= firstLine && f.Line <= oldLast)
            .GroupBy(f => f.RuleId).ToDictionary(g => g.Key, g => g.Count());

        // Hedeflenen her kural için üyedeki bulgu sayısı en az hedeflenen kadar azalmalı
        // (üyede aynı kuraldan hedeflenmeyen, ör. etiketsiz bir bulgu kalabilir).
        foreach (var targeted in target.Findings.GroupBy(f => f.RuleId))
        {
            var remaining = after.Count(f => f.RuleId == targeted.Key);
            if (remaining > before.GetValueOrDefault(targeted.Key) - targeted.Count())
            {
                return new FixVerification(FixStatus.StillReported, $"{targeted.Key} hâlâ bildiriliyor", newText);
            }
        }

        var added = after.GroupBy(f => f.RuleId).FirstOrDefault(g => g.Count() > before.GetValueOrDefault(g.Key));
        if (added is not null)
        {
            return new FixVerification(FixStatus.NewFinding, $"yeni {added.Key} bulgusu", newText);
        }

        // M5 (K-38): IV veri akışı. Öneride IV hatası varsa reddedilir. Tek istisna: hata özgün
        // üyede de aynen vardı ve düzeltilen bulgu IV ile ilgili değil (CRY001/CRY004); o zaman
        // hata önerinin getirdiği bir şey değildir. CRY002/CRY003 düzeltmesi IV'yi doğru bırakmalı.
        if (IvFlowCheck.Check(member) is { } ivProblem)
        {
            var ivRelated = target.Findings.Any(f => f.RuleId is "CRY002" or "CRY003");
            var preexisting = SyntaxFactory.ParseMemberDeclaration(memberText) is { } originalMember
                && IvFlowCheck.Check(originalMember) == ivProblem;
            if (ivRelated || !preexisting)
            {
                return new FixVerification(FixStatus.IvMisuse, ivProblem, newText);
            }
        }

        return new FixVerification(FixStatus.Fixed, string.Empty, newText);
    }

    /// <summary>Önceki hatalarda (çoklu küme olarak) karşılığı olmayan ilk yeni hata.</summary>
    private static string? NewErrors(ImmutableArray<string> before, ImmutableArray<string> after)
    {
        var remaining = before.GroupBy(error => error).ToDictionary(group => group.Key, group => group.Count());
        foreach (var error in after)
        {
            if (remaining.TryGetValue(error, out var count) && count > 0)
            {
                remaining[error] = count - 1;
                continue;
            }

            return error;
        }

        return null;
    }

    private ScanResult Scan(IReadOnlyCollection<SourceFile> sources)
        => _scanner.ScanSources(sources, new ScanRequest { RootPath = ".", CollectCompilationDiagnostics = true });

    // Derleme hatası metni "yol(satır,sütun): error CSxxxx: ..." biçiminde; satır numarası
    // düzeltmeden sonra kayabileceği için karşılaştırmada yalnızca hata kodu ve mesajı kullanılır.
    private static ImmutableArray<string> ErrorsIn(ScanResult result, string file)
        => result.CompilationErrors
            .Where(error => error.StartsWith(file + "(", StringComparison.Ordinal))
            .Select(error => error[(error.IndexOf("):", StringComparison.Ordinal) + 2)..].Trim())
            .ToImmutableArray();
}
