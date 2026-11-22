using System.Collections.Immutable;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules;

/// <summary>
/// CRY004 — Zayıf rastgelelik: <c>System.Random</c> çıktısının güvenlik amaçlı
/// bir değere (anahtar, IV, nonce, salt, token, parola) gitmesi.
///
/// Kuralın özü, <c>Random</c>'ın kripto dışı kullanımlarını (karıştırma, bekleme
/// süresi, arayüz, test verisi) ayıklamaktır. Bu yüzden <c>Random</c> çağrıları
/// doğrudan bildirilmez; önce güvenlik amaçlı <em>hedefler</em> bulunur, sonra
/// oraya giden değer <see cref="ValueOriginResolver"/> ile geriye izlenir ve
/// yalnızca kaynağında <c>System.Random</c> varsa bulgu üretilir.
///
/// Hedefler:
///   - kriptografi API'lerinin anahtar malzemesi girdileri (<see cref="KeyMaterial"/>),
///   - adı güvenlik amacı belirten yerel değişken/alan/özellik bildirimleri
///     (<c>token</c>, <c>salt</c>, <c>apiKey</c>; <c>keySize</c>/<c>tokenCount</c>
///     gibi ölçü adları hariç),
///   - adı güvenlik amacı belirten metotların dönüş değerleri (<c>GenerateToken</c>),
///   - adı güvenlik amacı belirten parametrelere giden argümanlar.
///
/// Bulgu, <c>Random</c> çıktısının üretildiği satıra konur (<c>rnd.Next(...)</c>,
/// <c>rnd.NextBytes(buffer)</c>), değerin sonradan taşındığı satıra değil.
/// </summary>
public sealed class WeakRandomnessRule : ICryptoRule
{
    private const string RandomMetadataName = "System.Random";

    /// <summary>Rastgele değer üreten Random üyeleri (NextBytes, Next, NextDouble, Shuffle...).</summary>
    private static readonly ImmutableHashSet<string> ProducerMethodNames = ImmutableHashSet.Create(
        StringComparer.Ordinal,
        "GetItems",
        "Shuffle",
        "Sample");

    public string RuleId => "CRY004";

    public string Title => "Zayıf rastgelelik (System.Random)";

    public Severity DefaultSeverity => Severity.High;

    public void Analyze(RuleContext context)
    {
        var randomType = CryptoTypeTable.For(context.Compilation).Type(RandomMetadataName);
        if (randomType is null)
        {
            return;
        }

        var resolver = new ValueOriginResolver(context);

        // 1) Kriptografi API'lerinin anahtar malzemesi girdileri.
        foreach (var sink in KeyMaterial.Collect(context))
        {
            Inspect(context, randomType, resolver.Resolve(sink.Value, sink.SinkNode, followConcatenation: true), sink.Target, sink.SinkNode);
        }

        // 2-4) Adı güvenlik amacı belirten bildirimler, dönüşler ve argümanlar.
        foreach (var node in context.Root.DescendantNodes())
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            switch (node)
            {
                case VariableDeclaratorSyntax declarator
                    when KeyMaterial.IsSecurityValueName(declarator.Identifier.ValueText):
                {
                    if (context.SemanticModel.GetDeclaredSymbol(declarator, context.CancellationToken)
                        is { } symbol
                        && KeyMaterial.IsSecurityValueType(
                            TypeOf(symbol),
                            declarator.Identifier.ValueText))
                    {
                        Inspect(
                            context,
                            randomType,
                            resolver.ResolveSymbol(symbol, followConcatenation: true),
                            declarator.Identifier.ValueText,
                            declarator);
                    }

                    break;
                }

                case PropertyDeclarationSyntax property
                    when KeyMaterial.IsSecurityValueName(property.Identifier.ValueText):
                {
                    if (context.SemanticModel.GetDeclaredSymbol(property, context.CancellationToken)
                        is { } symbol
                        && KeyMaterial.IsSecurityValueType(symbol.Type, property.Identifier.ValueText))
                    {
                        Inspect(
                            context,
                            randomType,
                            resolver.ResolveSymbol(symbol, followConcatenation: true),
                            property.Identifier.ValueText,
                            property);
                    }

                    break;
                }

                case MethodDeclarationSyntax method
                    when KeyMaterial.IsSecurityValueName(method.Identifier.ValueText)
                         && KeyMaterial.IsSecurityValueType(
                             context.SemanticModel
                                 .GetDeclaredSymbol(method, context.CancellationToken)?.ReturnType,
                             method.Identifier.ValueText):
                {
                    foreach (var returned in ReturnedExpressions(method))
                    {
                        Inspect(
                            context,
                            randomType,
                            resolver.Resolve(returned, followConcatenation: true),
                            method.Identifier.ValueText,
                            returned);
                    }

                    break;
                }

                // user.PasswordResetToken = ... / new Credentials { Token = ... }
                case AssignmentExpressionSyntax assignment
                    when assignment.IsKind(SyntaxKind.SimpleAssignmentExpression):
                {
                    var target = context.SemanticModel
                        .GetSymbolInfo(assignment.Left, context.CancellationToken).Symbol;

                    if (target is not null
                        && KeyMaterial.IsSecurityValueName(target.Name)
                        && KeyMaterial.IsSecurityValueType(TypeOf(target), target.Name))
                    {
                        Inspect(
                            context,
                            randomType,
                            resolver.Resolve(assignment.Right, assignment, followConcatenation: true),
                            target.Name,
                            assignment);
                    }

                    break;
                }

                case InvocationExpressionSyntax invocation:
                    InspectArguments(context, randomType, resolver, invocation, invocation.ArgumentList);
                    break;

                case ObjectCreationExpressionSyntax creation:
                    InspectArguments(context, randomType, resolver, creation, creation.ArgumentList);
                    break;
            }
        }
    }

    private void InspectArguments(
        RuleContext context,
        INamedTypeSymbol randomType,
        ValueOriginResolver resolver,
        SyntaxNode callNode,
        BaseArgumentListSyntax? argumentList)
    {
        if (argumentList is null || argumentList.Arguments.Count == 0)
        {
            return;
        }

        if (context.SemanticModel.GetSymbolInfo(callNode, context.CancellationToken).Symbol
            is not IMethodSymbol method)
        {
            return;
        }

        foreach (var argument in argumentList.Arguments)
        {
            if (ArgumentBinding.Parameter(method, argument) is { } parameter
                && !KeyMaterial.IsGenericCollectionParameter(parameter)
                && KeyMaterial.IsSecurityValueName(parameter.Name)
                && KeyMaterial.IsSecurityValueType(parameter.Type, parameter.Name))
            {
                Inspect(
                    context,
                    randomType,
                    resolver.Resolve(argument.Expression, callNode, followConcatenation: true),
                    parameter.Name,
                    callNode);
            }
        }
    }

    /// <summary>Kaynaklardan biri System.Random çıktısı mı? Öyleyse o satırı bildirir.</summary>
    private void Inspect(
        RuleContext context,
        INamedTypeSymbol randomType,
        ImmutableArray<ValueOrigin> origins,
        string target,
        SyntaxNode sinkNode)
    {
        foreach (var origin in origins)
        {
            if (FindRandomCall(context, randomType, origin.Node) is { } call)
            {
                Report(context, call, target, sinkNode);
            }
        }
    }

    /// <summary>Bulguyu Random çıktısının üretildiği satıra koyar.</summary>
    private static void Report(
        RuleContext context,
        InvocationExpressionSyntax call,
        string target,
        SyntaxNode sinkNode)
    {
        var reportNode = (SyntaxNode?)ExpressionContext.SplitInvocation(call).Name ?? call;
        var sinkLine = LineOf(sinkNode);
        var callLine = LineOf(reportNode);

        context.ReportOnce(
            reportNode,
            $"Güvenlik amaçlı değer ({target}) System.Random ile üretiliyor. System.Random "
            + "kriptografik değildir: durumu gözlemlenebilir ve çıktısı öngörülebilir. "
            + "RandomNumberGenerator.GetBytes/Fill (sayı için GetInt32) kullanın.",
            "System.Random",
            relatedLines: callLine == sinkLine ? null : new[] { sinkLine });
    }

    /// <summary>Düğümün içinde (ya da kendisinde) rastgele değer üreten bir Random çağrısı var mı?</summary>
    private static InvocationExpressionSyntax? FindRandomCall(
        RuleContext context,
        INamedTypeSymbol randomType,
        SyntaxNode node)
    {
        foreach (var invocation in node.DescendantNodesAndSelf().OfType<InvocationExpressionSyntax>())
        {
            if (context.SemanticModel.GetSymbolInfo(invocation, context.CancellationToken).Symbol
                is IMethodSymbol method
                && SymbolHelpers.InheritsFrom(method.ContainingType, randomType)
                && IsProducer(method))
            {
                return invocation;
            }
        }

        return null;
    }

    private static bool IsProducer(IMethodSymbol method)
        => method.Name.StartsWith("Next", StringComparison.Ordinal)
           || ProducerMethodNames.Contains(method.Name);

    private static IEnumerable<ExpressionSyntax> ReturnedExpressions(MethodDeclarationSyntax method)
    {
        if (method.ExpressionBody is { } expressionBody)
        {
            yield return expressionBody.Expression;
            yield break;
        }

        if (method.Body is null)
        {
            yield break;
        }

        foreach (var statement in method.Body
                     .DescendantNodes(node => node is not AnonymousFunctionExpressionSyntax
                         and not LocalFunctionStatementSyntax)
                     .OfType<ReturnStatementSyntax>())
        {
            if (statement.Expression is { } expression)
            {
                yield return expression;
            }
        }
    }

    /// <summary>Sembolün değer tipi (alan, özellik, yerel değişken, parametre).</summary>
    private static ITypeSymbol? TypeOf(ISymbol symbol) => symbol switch
    {
        ILocalSymbol local => local.Type,
        IFieldSymbol field => field.Type,
        IPropertySymbol property => property.Type,
        IParameterSymbol parameter => parameter.Type,
        _ => null,
    };

    private static int LineOf(SyntaxNode node)
        => node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
}
