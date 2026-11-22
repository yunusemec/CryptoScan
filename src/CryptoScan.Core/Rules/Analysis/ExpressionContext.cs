using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules.Analysis;

/// <summary>
/// Bir ifadenin sözdizimsel bağlamına dair, kuralların paylaştığı sorular.
/// (CRY002 ile birlikte doğan bu yardımcılar artık beş kural tarafından kullanılıyor.)
/// </summary>
public static class ExpressionContext
{
    /// <summary>Karşılaştırma amaçlı çağrılar: argüman olarak geçen değer yapılandırma değildir.</summary>
    private static readonly ImmutableHashSet<string> ComparisonMethodNames =
        ImmutableHashSet.Create(StringComparer.Ordinal, "Equals", "ReferenceEquals", "CompareTo", "HasFlag");

    /// <summary>
    /// Bir üye başvurusunu çevreleyen tam ifade: salt "ECB" değil, "CipherMode.ECB".
    /// Nitelikli ad, bağlama göre üye erişimi ya da nitelikli ad olarak ayrıştırılır;
    /// ikisi de tırmanılır.
    /// </summary>
    public static ExpressionSyntax WholeExpression(SimpleNameSyntax reference)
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
    /// İfade bir şifreleyiciyi/özeti yapılandırmıyor mu? Karşılaştırmalar, desen eşleme
    /// dalları ve <c>nameof</c> bu kapsamdadır: bunlar çoğu zaman zayıf değeri
    /// reddeden korumalardır, kullanım değildir.
    /// </summary>
    public static bool IsNonConfiguringUse(ExpressionSyntax expression)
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

            // Arama anahtarı: banned[CipherMode.ECB] ve sözlük başlatıcısındaki
            // [CipherMode.ECB] = "yasak". Değer burada bir tabloda satır adıdır,
            // şifreleyiciye verilen ayar değil.
            case ArgumentSyntax { Parent: BracketedArgumentListSyntax }:
                return true;

            // { CipherMode.ECB, "yasak" } biçimindeki sözlük başlatıcısı öğesinde
            // ilk ifade anahtardır.
            case InitializerExpressionSyntax initializer
                when initializer.IsKind(SyntaxKind.ComplexElementInitializerExpression)
                     && initializer.Expressions.Count > 0
                     && initializer.Expressions[0] == current:
                return true;

            default:
                return false;
        }
    }

    public static bool IsNameOfInvocation(InvocationExpressionSyntax invocation)
        => invocation.Expression is IdentifierNameSyntax { Identifier.ValueText: "nameof" };

    /// <summary>Çağrının ad düğümü ve (varsa) üzerinde çağrıldığı ifade.</summary>
    public static (SimpleNameSyntax? Name, ExpressionSyntax? Receiver) SplitInvocation(
        InvocationExpressionSyntax invocation)
        => invocation.Expression switch
        {
            MemberAccessExpressionSyntax memberAccess => (memberAccess.Name, memberAccess.Expression),
            MemberBindingExpressionSyntax memberBinding => (memberBinding.Name, null),
            IdentifierNameSyntax identifier => (identifier, null),
            _ => (null, null),
        };

    /// <summary>Parantez, dönüştürme ve null bastırma gibi değeri taşıyan sarmalları soyar.</summary>
    public static ExpressionSyntax Unwrap(ExpressionSyntax expression)
    {
        var current = expression;

        while (true)
        {
            switch (current)
            {
                case ParenthesizedExpressionSyntax parenthesized:
                    current = parenthesized.Expression;
                    continue;

                case CastExpressionSyntax cast:
                    current = cast.Expression;
                    continue;

                case PostfixUnaryExpressionSyntax postfix
                    when postfix.IsKind(SyntaxKind.SuppressNullableWarningExpression):
                    current = postfix.Operand;
                    continue;

                case BinaryExpressionSyntax asExpression when asExpression.IsKind(SyntaxKind.AsExpression):
                    current = asExpression.Left;
                    continue;

                default:
                    return current;
            }
        }
    }

    private static bool IsComparisonInvocation(InvocationExpressionSyntax invocation)
    {
        var name = SplitInvocation(invocation).Name?.Identifier.ValueText;
        return name is not null && ComparisonMethodNames.Contains(name);
    }
}
