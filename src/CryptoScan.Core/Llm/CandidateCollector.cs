using System.Collections.Immutable;
using System.Text;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Llm;

/// <summary>
/// Kural taramasından sonra LLM'e sorulacak adayları toplar (M4, K-33). LLM yalnızca
/// burada üretilen adaylara uygulanır; geri kalan bulgular kural tabanlı kalır.
///
/// <list type="bullet">
///   <item>CRY004 adayı: kuralın bildirmediği her <c>System.Random</c> üretici çağrısı
///   (<c>Next*</c>, <c>GetItems</c>, <c>Shuffle</c>). Kural değerin güvenlik amaçlı bir
///   hedefe gittiğini ad/tip ile kanıtlayamadığı için susmuştur; amacı model okur.</item>
///   <item>CRY003 doğrulaması: kuralın bildirdiği gömülü değer. Ad sezgisinin
///   yanlış pozitiflerini (ayar adı sabitleri) ayıklamak için.</item>
/// </list>
///
/// Kod parçasında yorumlar boşlukla değiştirilir: corpus etiketleri (<c>// EXPECT:</c>)
/// ve açıklama yorumları cevabı sızdırmasın, model kodu değerlendirsin.
/// </summary>
public static class CandidateCollector
{
    private const int MaxCallers = 3;

    /// <summary>
    /// Satır başına üst sınır. Küçültülmüş (minified) ya da gömülü veri satırları
    /// bağlamı şişirip model çalıştırıcısını düşürüyordu (GD koşusu, litedb ve tshock).
    /// </summary>
    public const int MaxLineLength = 240;

    public static ImmutableArray<LlmCandidate> Collect(
        Compilation compilation,
        IEnumerable<SyntaxTree> trees,
        IReadOnlyCollection<Finding> findings,
        LlmOptions options,
        CancellationToken cancellationToken = default)
    {
        var builder = ImmutableArray.CreateBuilder<LlmCandidate>();
        var randomType = CryptoTypeTable.For(compilation).Type("System.Random");

        foreach (var tree in trees)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var fileFindings = findings.Where(finding => finding.File == tree.FilePath).ToArray();
            var root = tree.GetRoot(cancellationToken);
            SemanticModel? model = null;
            string[]? lines = null;

            string[] Lines() => lines ??= StrippedLines(root);

            if (options.Cry004Candidates && randomType is not null)
            {
                var flagged = fileFindings
                    .Where(finding => finding.RuleId == "CRY004")
                    .Select(finding => finding.Line)
                    .ToHashSet();

                foreach (var invocation in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
                {
                    if (!LooksLikeProducer(invocation))
                    {
                        continue;
                    }

                    model ??= compilation.GetSemanticModel(tree);
                    if (model.GetSymbolInfo(invocation, cancellationToken).Symbol is not IMethodSymbol method
                        || !SymbolHelpers.InheritsFrom(method.ContainingType, randomType)
                        || !IsProducer(method))
                    {
                        continue;
                    }

                    var reportNode = (SyntaxNode?)ExpressionContext.SplitInvocation(invocation).Name ?? invocation;
                    var position = reportNode.GetLocation().GetLineSpan().StartLinePosition;
                    var line = position.Line + 1;
                    if (!flagged.Add(line))
                    {
                        continue; // kural zaten bildirdi ya da aynı satırda aday var
                    }

                    builder.Add(new LlmCandidate
                    {
                        Question = LlmQuestion.WeakRandomPurpose,
                        RuleId = "CRY004",
                        File = tree.FilePath,
                        Line = line,
                        Column = position.Character + 1,
                        Subject = Compact(invocation.WithoutTrivia().ToString()),
                        Snippet = Snippet(root, model, invocation, line, Lines(), options.SnippetMaxLines, includeCallers: true, cancellationToken),
                    });
                }
            }

            if (options.VerifyCry003 != "off")
            {
                foreach (var finding in fileFindings.Where(finding => finding.RuleId == "CRY003"))
                {
                    if (options.VerifyCry003 is "declaration" or "literal"
                        && !HardcodedSecretRule.IsDeclarationFinding(finding))
                    {
                        continue;
                    }

                    // K-34: tahmin edilebilir (boş/tümü sıfır) değerler "ad mı, sır mı?" sorusuna
                    // uymuyor; model bunları sır değil sayıp doğru bulguyu düşürüyordu (v3).
                    if (options.VerifyCry003 == "literal" && HardcodedSecretRule.IsPredictableFinding(finding))
                    {
                        continue;
                    }

                    var text = tree.GetText(cancellationToken);
                    if (finding.Line - 1 >= text.Lines.Count)
                    {
                        continue;
                    }

                    var lineStart = text.Lines[finding.Line - 1].Start;
                    var node = root.FindToken(lineStart + Math.Max(0, finding.Column - 1)).Parent ?? root;
                    model ??= compilation.GetSemanticModel(tree);

                    builder.Add(new LlmCandidate
                    {
                        Question = LlmQuestion.SecretVerification,
                        RuleId = "CRY003",
                        File = tree.FilePath,
                        Line = finding.Line,
                        Column = finding.Column,
                        Subject = Compact(Lines()[finding.Line - 1]),
                        Snippet = Snippet(root, model, node, finding.Line, Lines(), options.SnippetMaxLines, includeCallers: false, cancellationToken),
                    });
                }
            }
        }

        return builder.ToImmutable();
    }

    /// <summary>Sembol çözmeden önce ucuz ad süzgeci (büyük depolarda semantic model maliyetini düşürür).</summary>
    private static bool LooksLikeProducer(InvocationExpressionSyntax invocation)
        => ExpressionContext.SplitInvocation(invocation).Name?.Identifier.ValueText is { } name
           && (name.StartsWith("Next", StringComparison.Ordinal) || name is "GetItems" or "Shuffle");

    private static bool IsProducer(IMethodSymbol method)
        => method.Name.StartsWith("Next", StringComparison.Ordinal) || method.Name is "GetItems" or "Shuffle";

    /// <summary>
    /// Kaynağın satırları, yorumlar boşlukla değiştirilmiş hâlde. Satır numaraları korunur.
    /// </summary>
    public static string[] StrippedLines(SyntaxNode root)
    {
        var chars = root.ToFullString().ToCharArray();

        foreach (var trivia in root.DescendantTrivia(descendIntoTrivia: true))
        {
            if (!trivia.IsKind(SyntaxKind.SingleLineCommentTrivia)
                && !trivia.IsKind(SyntaxKind.MultiLineCommentTrivia)
                && !trivia.IsKind(SyntaxKind.SingleLineDocumentationCommentTrivia)
                && !trivia.IsKind(SyntaxKind.MultiLineDocumentationCommentTrivia))
            {
                continue;
            }

            for (var index = trivia.FullSpan.Start; index < trivia.FullSpan.End && index < chars.Length; index++)
            {
                if (chars[index] is not ('\n' or '\r'))
                {
                    chars[index] = ' ';
                }
            }
        }

        return new string(chars).Replace("\r\n", "\n").Replace('\r', '\n').Split('\n')
            .Select(line => line.TrimEnd())
            .ToArray();
    }

    /// <summary>
    /// Hedefin içinde bulunduğu üye (metot, özellik, alan, yapıcı) ve tipin başlık satırı;
    /// üye uzunsa hedef satırın çevresinde bir pencere. CRY004'te aynı dosyadaki
    /// çağıranların satırları da eklenir (değerin nereye gittiği görünsün).
    /// </summary>
    private static string Snippet(
        SyntaxNode root,
        SemanticModel model,
        SyntaxNode target,
        int targetLine,
        string[] lines,
        int maxLines,
        bool includeCallers,
        CancellationToken cancellationToken)
    {
        var shown = new SortedSet<int>();

        var member = target.AncestorsAndSelf().FirstOrDefault(node =>
            node is BaseMethodDeclarationSyntax
                or BasePropertyDeclarationSyntax
                or BaseFieldDeclarationSyntax
                or GlobalStatementSyntax);

        var (first, last) = member is null
            ? (targetLine - 10, targetLine + 10)
            : (LineOf(member.GetLocation(), start: true), LineOf(member.GetLocation(), start: false));

        // Üyenin öznitelikleri yorum gibi sızıntı taşımaz ama yer kaplar; gövdeye odaklan.
        if (last - first + 1 > maxLines)
        {
            var half = maxLines / 2;
            var windowFirst = Math.Max(first, targetLine - half);
            var windowLast = Math.Min(last, windowFirst + maxLines - 1);
            windowFirst = Math.Max(first, windowLast - maxLines + 1);
            (first, last) = (windowFirst, windowLast);
        }

        for (var line = Math.Max(1, first); line <= Math.Min(lines.Length, last); line++)
        {
            shown.Add(line);
        }

        // Tipin başlığı: "public sealed class OtpService : IOtpService"
        if (target.Ancestors().OfType<BaseTypeDeclarationSyntax>().FirstOrDefault() is { } type)
        {
            shown.Add(type.Identifier.GetLocation().GetLineSpan().StartLinePosition.Line + 1);

            // Random alanı/özelliği bildirimi: hangi üreteç olduğu görünsün (yalnızca CRY004).
            if (includeCallers && target is InvocationExpressionSyntax invocation
                && ExpressionContext.SplitInvocation(invocation).Receiver is { } receiver
                && model.GetSymbolInfo(receiver, cancellationToken).Symbol is IFieldSymbol or IPropertySymbol
                && model.GetSymbolInfo(receiver, cancellationToken).Symbol!.DeclaringSyntaxReferences.FirstOrDefault() is { } declaration
                && declaration.SyntaxTree == root.SyntaxTree)
            {
                shown.Add(declaration.GetSyntax(cancellationToken).GetLocation().GetLineSpan().StartLinePosition.Line + 1);
            }
        }

        if (includeCallers
            && member is BaseMethodDeclarationSyntax method
            && model.GetDeclaredSymbol(method, cancellationToken) is { } methodSymbol)
        {
            var callers = 0;
            foreach (var call in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
            {
                if (call.Span.IntersectsWith(method.Span)
                    || ExpressionContext.SplitInvocation(call).Name?.Identifier.ValueText != methodSymbol.Name
                    || !SymbolEqualityComparer.Default.Equals(
                        model.GetSymbolInfo(call, cancellationToken).Symbol?.OriginalDefinition,
                        methodSymbol.OriginalDefinition))
                {
                    continue;
                }

                var callLine = LineOf(call.GetLocation(), start: true);
                shown.Add(callLine);

                // Çağıranın üye başlığı: değerin hangi bağlamda kullanıldığını söyler.
                if (call.Ancestors().OfType<BaseMethodDeclarationSyntax>().FirstOrDefault() is { } caller)
                {
                    shown.Add(LineOf(caller.GetLocation(), start: true));
                }

                if (++callers == MaxCallers)
                {
                    break;
                }
            }
        }

        return Render(lines, shown, targetLine);
    }

    private static string Render(string[] lines, SortedSet<int> shown, int targetLine)
    {
        var builder = new StringBuilder();
        var previous = 0;

        foreach (var line in shown)
        {
            if (line < 1 || line > lines.Length || string.IsNullOrWhiteSpace(lines[line - 1]))
            {
                continue;
            }

            if (previous != 0 && line > previous + 1)
            {
                builder.Append("        ...\n");
            }

            builder.Append(line == targetLine ? ">> " : "   ")
                .Append(line.ToString().PadLeft(4))
                .Append(" | ")
                .Append(lines[line - 1].Length <= MaxLineLength
                    ? lines[line - 1]
                    : lines[line - 1][..MaxLineLength] + " …")
                .Append('\n');
            previous = line;
        }

        return builder.ToString().TrimEnd('\n');
    }

    private static int LineOf(Location location, bool start)
    {
        var span = location.GetLineSpan();
        return (start ? span.StartLinePosition.Line : span.EndLinePosition.Line) + 1;
    }

    private static string Compact(string text)
    {
        var compact = string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return compact.Length <= 200 ? compact : compact[..200] + "…";
    }
}
