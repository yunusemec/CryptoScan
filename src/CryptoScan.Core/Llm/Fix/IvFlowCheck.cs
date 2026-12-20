using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Llm.Fix;

/// <summary>
/// M5 ilk sürüm (K-38): düzeltme önerisinde IV'nin veri akışını sözdizimi düzeyinde sınar.
/// M4(b) örnekleminde derlenip bulguyu kaldıran ama yanlış olan önerilerin hepsi IV
/// yönetimiydi. Üç hata aranır:
/// <list type="number">
///   <item>Şifrelemede rastgele IV üretiliyor ama çıktıya (dönüş, kopya, akış, out parametresi) yazılmıyor: veri çözülemez.</item>
///   <item>Çözmede yeni rastgele IV üretiliyor: IV şifreli veriden ya da parametreden okunmalı.</item>
///   <item>IV ortam değişkeninden ya da metin sabitinden geliyor: her şifrelemede aynı IV.</item>
/// </list>
/// Sözdizimine dayandığı için bir sezgisel; anlamsal model kullanılmaz, yalnızca önerilen üyeye bakılır.
/// </summary>
public static class IvFlowCheck
{
    private static readonly HashSet<string> EncryptCalls = new(StringComparer.Ordinal) { "CreateEncryptor", "EncryptCbc", "EncryptCfb" };

    private static readonly HashSet<string> DecryptCalls = new(StringComparer.Ordinal) { "CreateDecryptor", "DecryptCbc", "DecryptCfb" };

    private static readonly HashSet<string> OutputCalls = new(StringComparer.Ordinal)
    {
        "BlockCopy", "Copy", "CopyTo", "TryCopyTo", "Write", "WriteAsync", "Concat", "Append", "AddRange", "Add",
    };

    /// <summary>Sorun yoksa null; varsa Türkçe kısa açıklama.</summary>
    public static string? Check(MemberDeclarationSyntax member)
    {
        var invocations = member.DescendantNodes().OfType<InvocationExpressionSyntax>().ToArray();
        var encrypting = invocations.Any(call => EncryptCalls.Contains(NameOf(call)));
        var decrypting = invocations.Any(call => DecryptCalls.Contains(NameOf(call)));
        if (!encrypting && !decrypting)
        {
            return null;
        }

        foreach (var assignment in member.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            if (IsIvTarget(assignment.Left) && IsStaticSource(assignment.Right))
            {
                return "IV sabit bir kaynaktan geliyor (ortam değişkeni ya da metin): her şifrelemede aynı IV";
            }
        }

        var randomIvs = RandomBuffers(member, invocations);
        foreach (var name in randomIvs)
        {
            var usedAsIv = IsUsedAsIv(member, invocations, name);
            if (!usedAsIv)
            {
                continue;
            }

            if (decrypting && !encrypting)
            {
                return $"çözmede yeni rastgele IV ({name}) kullanılıyor: IV şifreli veriden ya da parametreden okunmalı";
            }

            if (encrypting && !ReachesOutput(member, name))
            {
                return $"rastgele IV ({name}) çıktıya yazılmıyor: şifreli veri çözülemez";
            }
        }

        // aes.GenerateIV(): IV algoritma nesnesinde kalır; şifrelemede aes.IV çıktıya gitmeli.
        foreach (var call in invocations.Where(call => NameOf(call) == "GenerateIV"))
        {
            if (call.Expression is not MemberAccessExpressionSyntax access)
            {
                continue;
            }

            var ivText = access.Expression.ToString() + ".IV";
            if (decrypting && !encrypting)
            {
                return "çözmede GenerateIV() çağrılıyor: IV şifreli veriden okunmalı";
            }

            if (encrypting && !ReachesOutput(member, ivText))
            {
                return $"GenerateIV() ile üretilen IV ({ivText}) çıktıya yazılmıyor: şifreli veri çözülemez";
            }
        }

        return null;
    }

    private static string NameOf(InvocationExpressionSyntax call) => call.Expression switch
    {
        MemberAccessExpressionSyntax access => access.Name.Identifier.ValueText,
        IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
        _ => string.Empty,
    };

    private static bool IsIvTarget(ExpressionSyntax expression)
        => expression is MemberAccessExpressionSyntax { Name.Identifier.ValueText: "IV" };

    private static bool IsStaticSource(ExpressionSyntax expression)
        => expression.DescendantNodesAndSelf().Any(node =>
            node is InvocationExpressionSyntax call && NameOf(call) == "GetEnvironmentVariable"
            || node is LiteralExpressionSyntax literal && literal.IsKind(SyntaxKind.StringLiteralExpression));

    /// <summary>Rastgele doldurulan yerel tamponların adları.</summary>
    private static HashSet<string> RandomBuffers(MemberDeclarationSyntax member, InvocationExpressionSyntax[] invocations)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        var rngLocals = member.DescendantNodes().OfType<VariableDeclaratorSyntax>()
            .Where(d => d.Initializer?.Value.ToString().Contains("RandomNumberGenerator.Create", StringComparison.Ordinal) == true)
            .Select(d => d.Identifier.ValueText)
            .ToHashSet(StringComparer.Ordinal);

        foreach (var declarator in member.DescendantNodes().OfType<VariableDeclaratorSyntax>())
        {
            if (declarator.Initializer?.Value is InvocationExpressionSyntax init
                && NameOf(init) == "GetBytes"
                && IsRandomReceiver(init, rngLocals))
            {
                names.Add(declarator.Identifier.ValueText);
            }
        }

        foreach (var assignment in member.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            if (assignment.Left is IdentifierNameSyntax target
                && assignment.Right is InvocationExpressionSyntax init
                && NameOf(init) == "GetBytes"
                && IsRandomReceiver(init, rngLocals))
            {
                names.Add(target.Identifier.ValueText);
            }
        }

        foreach (var call in invocations)
        {
            if (NameOf(call) is "Fill" or "GetBytes" or "GetNonZeroBytes"
                && IsRandomReceiver(call, rngLocals)
                && call.ArgumentList.Arguments.FirstOrDefault()?.Expression is { } argument
                && RootIdentifier(argument) is { } name)
            {
                names.Add(name);
            }
        }

        return names;
    }

    private static bool IsRandomReceiver(InvocationExpressionSyntax call, HashSet<string> rngLocals)
        => call.Expression is MemberAccessExpressionSyntax access
           && (access.Expression.ToString().EndsWith("RandomNumberGenerator", StringComparison.Ordinal)
               || access.Expression is IdentifierNameSyntax local && rngLocals.Contains(local.Identifier.ValueText));

    /// <summary>iv, iv.AsSpan(), iv.AsSpan(0, 16) -> "iv".</summary>
    private static string? RootIdentifier(ExpressionSyntax expression) => expression switch
    {
        IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
        InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax access } => RootIdentifier(access.Expression),
        MemberAccessExpressionSyntax access when access.Name.Identifier.ValueText is "Span" or "Memory" => RootIdentifier(access.Expression),
        _ => null,
    };

    private static bool IsInIvSlot(ExpressionSyntax expression)
    {
        for (SyntaxNode? node = expression; node is not null and not StatementSyntax; node = node.Parent)
        {
            if (node is ArgumentSyntax { Parent: ArgumentListSyntax { Parent: InvocationExpressionSyntax call } list } argument
                && (EncryptCalls.Contains(NameOf(call)) || DecryptCalls.Contains(NameOf(call)))
                && list.Arguments.IndexOf(argument) >= 1)
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsUsedAsIv(MemberDeclarationSyntax member, InvocationExpressionSyntax[] invocations, string name)
    {
        if (member.DescendantNodes().OfType<AssignmentExpressionSyntax>()
            .Any(a => IsIvTarget(a.Left) && RootIdentifier(a.Right) == name))
        {
            return true;
        }

        return invocations.Any(call =>
            (EncryptCalls.Contains(NameOf(call)) || DecryptCalls.Contains(NameOf(call)))
            && call.ArgumentList.Arguments.Skip(1).Any(argument => RootIdentifier(argument.Expression) == name));
    }

    /// <summary>
    /// IV çıktıya gidiyor mu: dönüş ifadesinde, kopyalama/yazma çağrısının argümanında ya da alıcısında,
    /// out/ref parametresine, alana veya özelliğe atamada geçiyor mu?
    /// </summary>
    private static bool ReachesOutput(MemberDeclarationSyntax member, string ivText)
    {
        // IV yuvası (EncryptCbc(data, iv), CreateEncryptor(key, iv)) çıktı sayılmaz: orada IV yalnızca tüketiliyor.
        bool Mentions(SyntaxNode node) => node.DescendantNodesAndSelf().OfType<ExpressionSyntax>()
            .Any(expression => expression is IdentifierNameSyntax or MemberAccessExpressionSyntax
                && expression.ToString() == ivText
                && !IsInIvSlot(expression));

        // IV zaten bir out/ref parametresiyse çağırana gidiyor.
        if (member.DescendantNodes().OfType<ParameterSyntax>().Any(parameter =>
                parameter.Identifier.ValueText == ivText
                && parameter.Modifiers.Any(modifier => modifier.IsKind(SyntaxKind.OutKeyword) || modifier.IsKind(SyntaxKind.RefKeyword))))
        {
            return true;
        }

        foreach (var node in member.DescendantNodes())
        {
            switch (node)
            {
                case ReturnStatementSyntax { Expression: { } returned } when Mentions(returned):
                case ArrowExpressionClauseSyntax arrow when Mentions(arrow.Expression):
                    return true;

                case InvocationExpressionSyntax call when OutputCalls.Contains(NameOf(call))
                                                          && (Mentions(call.ArgumentList)
                                                              || call.Expression is MemberAccessExpressionSyntax receiver && Mentions(receiver.Expression)):
                    return true;

                case AssignmentExpressionSyntax assignment when !IsIvTarget(assignment.Left)
                                                                && Mentions(assignment.Right)
                                                                && assignment.Left is not IdentifierNameSyntax { Parent: VariableDeclaratorSyntax }:
                    // out parametresi, alan, özellik ya da başka bir yerel değişkene aktarma (ör. sonuç dizisine).
                    return true;

                case ObjectCreationExpressionSyntax creation when creation.ArgumentList is { } arguments && Mentions(arguments):
                case ImplicitObjectCreationExpressionSyntax implicitCreation when Mentions(implicitCreation.ArgumentList):
                case TupleExpressionSyntax tuple when Mentions(tuple):
                    return true;
            }
        }

        return false;
    }
}
