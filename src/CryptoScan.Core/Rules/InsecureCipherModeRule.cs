using System.Collections.Immutable;
using CryptoScan.Core.Model;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules;

/// <summary>
/// CRY002 — Güvensiz şifreleme modu (ECB).
///
/// Tespit iki yoldan yapılır, ikisi de semantic model üzerinden:
///   1. <c>System.Security.Cryptography.CipherMode.ECB</c> enum üyesine yapılan
///      doğrudan başvurular (using alias ile yazılmış olsa da sembol çözümlendiği
///      için yakalanır).
///   2. <c>SymmetricAlgorithm</c> üzerindeki tek seferlik (one-shot)
///      <c>EncryptEcb</c> / <c>DecryptEcb</c> çağrıları.
///
/// Bulgu, ECB değerinin koda <em>girdiği</em> satıra konur: sabit alan bildirimi,
/// <c>return CipherMode.ECB;</c> ya da doğrudan atama. Değerin sonradan taşındığı
/// satırlar (<c>aes.Mode = _mode;</c>) ayrıca bildirilmez; aksi halde aynı sorun
/// için birden fazla bulgu üretilirdi.
///
/// ECB değerini yapılandırma amacıyla kullanmayan başvurular ayıklanır:
/// karşılaştırmalar (<c>mode == CipherMode.ECB</c>), desen eşleme dalları
/// (<c>case CipherMode.ECB:</c>) ve <c>nameof</c>. Bunlar genellikle ECB
/// değerini reddeden korumalardır.
/// </summary>
public sealed class InsecureCipherModeRule : ICryptoRule
{
    private const string CipherModeMetadataName = "System.Security.Cryptography.CipherMode";
    private const string SymmetricAlgorithmMetadataName = "System.Security.Cryptography.SymmetricAlgorithm";
    private const string EcbMemberName = "ECB";
    private const string ModePropertyName = "Mode";

    private static readonly ImmutableHashSet<string> OneShotEcbMethodNames =
        ImmutableHashSet.Create(StringComparer.Ordinal, "EncryptEcb", "DecryptEcb");

    /// <summary>Karşılaştırma amaçlı çağrılar: argüman olarak geçen ECB yapılandırma değildir.</summary>
    private static readonly ImmutableHashSet<string> ComparisonMethodNames =
        ImmutableHashSet.Create(StringComparer.Ordinal, "Equals", "ReferenceEquals", "CompareTo", "HasFlag");

    private const string EnumReferenceMessage =
        "ECB şifreleme modu seçiliyor. ECB, aynı düz metin bloğunu her zaman aynı şifreli metne "
        + "dönüştürdüğü için veri desenlerini sızdırır. IV/nonce kullanan bir mod seçin; "
        + "bütünlük de gerekiyorsa AES-GCM kullanın.";

    private const string OneShotMessage =
        "ECB modunda tek seferlik şifreleme/çözme çağrısı. ECB blok desenlerini koruduğu için "
        + "gizliliği sağlamaz; AES-GCM veya rastgele IV ile CBC kullanın.";

    public string RuleId => "CRY002";

    public string Title => "Güvensiz şifreleme modu (ECB)";

    public Severity DefaultSeverity => Severity.High;

    public void Analyze(RuleContext context)
    {
        var cipherModeType = context.Compilation.GetTypeByMetadataName(CipherModeMetadataName);
        var symmetricAlgorithmType = context.Compilation.GetTypeByMetadataName(SymmetricAlgorithmMetadataName);

        if (cipherModeType is null && symmetricAlgorithmType is null)
        {
            // Hedef kod System.Security.Cryptography tiplerini hiç tanımıyor.
            return;
        }

        var ecbConstantValue = cipherModeType is null ? null : GetEcbConstantValue(cipherModeType);

        foreach (var node in context.Root.DescendantNodes())
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            switch (node)
            {
                case IdentifierNameSyntax { Identifier.ValueText: EcbMemberName } reference
                    when cipherModeType is not null:
                    AnalyzeEnumMemberReference(context, reference, cipherModeType, symmetricAlgorithmType);
                    break;

                case CastExpressionSyntax cast
                    when cipherModeType is not null && ecbConstantValue is not null:
                    AnalyzeNumericCast(context, cast, cipherModeType, symmetricAlgorithmType, ecbConstantValue.Value);
                    break;

                case InvocationExpressionSyntax invocation
                    when symmetricAlgorithmType is not null:
                    AnalyzeOneShotCall(context, invocation, symmetricAlgorithmType);
                    break;
            }
        }
    }

    /// <summary>CipherMode.ECB (ya da alias ile Mode.ECB) başvurusu.</summary>
    private void AnalyzeEnumMemberReference(
        RuleContext context,
        SimpleNameSyntax reference,
        INamedTypeSymbol cipherModeType,
        INamedTypeSymbol? symmetricAlgorithmType)
    {
        if (context.SemanticModel.GetSymbolInfo(reference, context.CancellationToken).Symbol is not IFieldSymbol field)
        {
            return;
        }

        if (!field.IsConst
            || field.Name != EcbMemberName
            || !SymbolEqualityComparer.Default.Equals(field.ContainingType, cipherModeType))
        {
            return;
        }

        var expression = WholeExpression(reference);
        if (IsNonConfiguringUse(expression))
        {
            return;
        }

        context.Report(
            reference.GetLocation(),
            EnumReferenceMessage,
            DescribeConfiguredAlgorithm(context, expression, symmetricAlgorithmType));
    }

    /// <summary>(CipherMode)2 gibi sayısal kaçamaklar.</summary>
    private void AnalyzeNumericCast(
        RuleContext context,
        CastExpressionSyntax cast,
        INamedTypeSymbol cipherModeType,
        INamedTypeSymbol? symmetricAlgorithmType,
        int ecbConstantValue)
    {
        if (cast.Expression is not LiteralExpressionSyntax literal)
        {
            return;
        }

        var castType = context.SemanticModel.GetTypeInfo(cast.Type, context.CancellationToken).Type;
        if (!SymbolEqualityComparer.Default.Equals(castType, cipherModeType))
        {
            return;
        }

        var constant = context.SemanticModel.GetConstantValue(literal, context.CancellationToken);
        if (!constant.HasValue || constant.Value is not int value || value != ecbConstantValue)
        {
            return;
        }

        if (IsNonConfiguringUse(cast))
        {
            return;
        }

        context.Report(
            cast.GetLocation(),
            EnumReferenceMessage,
            DescribeConfiguredAlgorithm(context, cast, symmetricAlgorithmType));
    }

    /// <summary>aes.EncryptEcb(...) / tripleDes.DecryptEcb(...) çağrıları.</summary>
    private void AnalyzeOneShotCall(
        RuleContext context,
        InvocationExpressionSyntax invocation,
        INamedTypeSymbol symmetricAlgorithmType)
    {
        var (nameSyntax, receiver) = SplitInvocation(invocation);
        if (nameSyntax is null || !OneShotEcbMethodNames.Contains(nameSyntax.Identifier.ValueText))
        {
            return;
        }

        if (context.SemanticModel.GetSymbolInfo(invocation, context.CancellationToken).Symbol is not IMethodSymbol method)
        {
            return;
        }

        if (!OneShotEcbMethodNames.Contains(method.Name)
            || !SymbolHelpers.InheritsFrom(method.ContainingType, symmetricAlgorithmType))
        {
            return;
        }

        var algorithm = "ECB";
        if (receiver is not null)
        {
            var receiverType = context.SemanticModel.GetTypeInfo(receiver, context.CancellationToken).Type;
            if (SymbolHelpers.InheritsFrom(receiverType, symmetricAlgorithmType))
            {
                algorithm = $"{SymbolHelpers.FriendlyAlgorithmName(receiverType!)}-ECB";
            }
        }
        else if (SymbolHelpers.InheritsFrom(method.ContainingType, symmetricAlgorithmType))
        {
            algorithm = $"{SymbolHelpers.FriendlyAlgorithmName(method.ContainingType)}-ECB";
        }

        context.Report(nameSyntax.GetLocation(), OneShotMessage, algorithm);
    }

    private static (SimpleNameSyntax? Name, ExpressionSyntax? Receiver) SplitInvocation(InvocationExpressionSyntax invocation)
        => invocation.Expression switch
        {
            MemberAccessExpressionSyntax memberAccess => (memberAccess.Name, memberAccess.Expression),
            MemberBindingExpressionSyntax memberBinding => (memberBinding.Name, null),
            IdentifierNameSyntax identifier => (identifier, null),
            _ => (null, null),
        };

    /// <summary>
    /// ECB başvurusunu çevreleyen tam ifade: salt "ECB" değil, "CipherMode.ECB".
    /// Nitelikli ad, bağlama göre üye erişimi (<c>CipherMode.ECB</c>) ya da nitelikli
    /// ad (<c>x is CipherMode.ECB</c> deseninde) olarak ayrıştırılır; ikisi de tırmanılır.
    /// </summary>
    private static ExpressionSyntax WholeExpression(SimpleNameSyntax reference)
    {
        ExpressionSyntax current = reference;

        while (true)
        {
            switch (current.Parent)
            {
                case MemberAccessExpressionSyntax memberAccess when memberAccess.Name == current:
                    current = memberAccess;
                    continue;

                case QualifiedNameSyntax qualified when qualified.Right == current:
                    current = qualified;
                    continue;

                default:
                    return current;
            }
        }
    }

    /// <summary>
    /// ECB başvurusu bir şifreleyiciyi yapılandırmıyor mu? Karşılaştırmalar, desen
    /// eşleme dalları ve nameof bu kapsamdadır: bunlar çoğu zaman ECB değerini
    /// reddeden korumalardır.
    /// </summary>
    private static bool IsNonConfiguringUse(ExpressionSyntax expression)
    {
        if (expression.Ancestors().OfType<InvocationExpressionSyntax>().Any(IsNameOfInvocation))
        {
            return true;
        }

        SyntaxNode current = expression;
        var parent = current.Parent;

        while (parent is ParenthesizedExpressionSyntax)
        {
            current = parent;
            parent = parent.Parent;
        }

        switch (parent)
        {
            // mode == CipherMode.ECB, mode != CipherMode.ECB ve
            // mode is CipherMode.ECB (nitelikli ad sağda olduğu için ikili ifade olarak ayrışır)
            case BinaryExpressionSyntax binary
                when binary.IsKind(SyntaxKind.EqualsExpression)
                     || binary.IsKind(SyntaxKind.NotEqualsExpression)
                     || binary.IsKind(SyntaxKind.IsExpression):
                return true;

            // case CipherMode.ECB:
            case CaseSwitchLabelSyntax:
                return true;

            // x is CipherMode.ECB, CipherMode.ECB => ...
            case ConstantPatternSyntax:
            case TypePatternSyntax:
                return true;

            // mode.Equals(CipherMode.ECB)
            case ArgumentSyntax { Parent: ArgumentListSyntax { Parent: InvocationExpressionSyntax invocation } }
                when IsComparisonInvocation(invocation):
                return true;

            default:
                return false;
        }
    }

    private static bool IsNameOfInvocation(InvocationExpressionSyntax invocation)
        => invocation.Expression is IdentifierNameSyntax { Identifier.ValueText: "nameof" };

    private static bool IsComparisonInvocation(InvocationExpressionSyntax invocation)
    {
        var name = invocation.Expression switch
        {
            MemberAccessExpressionSyntax memberAccess => memberAccess.Name.Identifier.ValueText,
            MemberBindingExpressionSyntax memberBinding => memberBinding.Name.Identifier.ValueText,
            IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
            _ => null,
        };

        return name is not null && ComparisonMethodNames.Contains(name);
    }

    /// <summary>
    /// "aes.Mode = CipherMode.ECB" biçimindeki atamalarda hedef algoritmayı adlandırır,
    /// böylece bulgu "AES-ECB" diyebilir. Aksi halde yalnızca "ECB".
    /// </summary>
    private static string DescribeConfiguredAlgorithm(
        RuleContext context,
        ExpressionSyntax ecbExpression,
        INamedTypeSymbol? symmetricAlgorithmType)
    {
        if (symmetricAlgorithmType is null)
        {
            return "ECB";
        }

        var assignment = ecbExpression.FirstAncestorOrSelf<AssignmentExpressionSyntax>();
        if (assignment?.Left is MemberAccessExpressionSyntax { Name.Identifier.ValueText: ModePropertyName } target)
        {
            var receiverType = context.SemanticModel.GetTypeInfo(target.Expression, context.CancellationToken).Type;
            if (SymbolHelpers.InheritsFrom(receiverType, symmetricAlgorithmType))
            {
                return $"{SymbolHelpers.FriendlyAlgorithmName(receiverType!)}-ECB";
            }
        }

        return "ECB";
    }

    private static int? GetEcbConstantValue(INamedTypeSymbol cipherModeType)
    {
        foreach (var member in cipherModeType.GetMembers(EcbMemberName))
        {
            if (member is IFieldSymbol { HasConstantValue: true } field && field.ConstantValue is int value)
            {
                return value;
            }
        }

        return null;
    }
}
