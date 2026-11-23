using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Bir ifadenin <em>sabit</em> değerini geriye doğru izler. Envanterin
/// parametre okuması için gerekli: <c>aes.Mode = LegacyMode;</c> satırında mod
/// değeri burada değil, <c>LegacyMode</c> alanının bildiriminde yazılıdır.
///
/// Kurallardaki <see cref="ValueOriginResolver"/>'dan farkı: o anahtar malzemesi
/// gibi <em>içeriği</em> olan değerleri izler ve kaynak düğümünü döndürür; bu
/// sınıf yalnızca tek bir sabiti (enum üyesi, tamsayı, metin) çözer ve değeri
/// döndürür. İzlenen yollar:
///   - bildirimdeki başlatıcı (<c>const CipherMode M = CipherMode.ECB;</c>),
///   - bildiren tip içindeki atamalar (<c>_mode = CipherMode.ECB;</c>),
///   - kaynak kodda tanımlı metot/özellik dönüşleri
///     (<c>static CipherMode Mode() => CipherMode.ECB;</c>).
///
/// Parametreler kaynak sayılmaz: değeri çağırandan gelir, kodda sabit değildir.
/// </summary>
internal sealed class ConstantValueResolver
{
    private const int MaxDepth = 4;

    private readonly SemanticModelCache _models;
    private readonly CancellationToken _cancellationToken;

    public ConstantValueResolver(SemanticModelCache models, CancellationToken cancellationToken)
    {
        _models = models;
        _cancellationToken = cancellationToken;
    }

    /// <summary>
    /// İfadenin sabit değeri ve değerin <em>yazıldığı</em> ifade; çözümlenemezse null.
    /// Kaynak düğümü envanterde ayrıca işe yarar: parametrenin gerçekten verildiği
    /// satır, varlığın kanıtına "yapılandırma" konumu olarak eklenir ve o satırdaki
    /// kural bulgusu (ör. CRY002) varlığa bağlanır.
    /// </summary>
    public ResolvedConstant? Resolve(ExpressionSyntax expression)
        => Resolve(expression, 0, new HashSet<ISymbol>(SymbolEqualityComparer.Default));

    /// <summary>İfadenin sabit değeri <see cref="int"/> ise onu, değilse null.</summary>
    public int? ResolveInt32(ExpressionSyntax expression)
        => Resolve(expression) is { Value: int value } ? value : null;

    /// <summary>İfadenin sabit değeri metin ise onu, değilse null.</summary>
    public string? ResolveString(ExpressionSyntax expression)
        => Resolve(expression) is { Value: string value } ? value : null;

    private ResolvedConstant? Resolve(ExpressionSyntax expression, int depth, HashSet<ISymbol> visited)
    {
        if (depth > MaxDepth)
        {
            return null;
        }

        _cancellationToken.ThrowIfCancellationRequested();

        var model = _models.For(expression.SyntaxTree);
        if (model is null)
        {
            return null;
        }

        var unwrapped = ExpressionContext.Unwrap(expression);
        var symbol = model.GetSymbolInfo(unwrapped, _cancellationToken).Symbol;

        // Kaynak kodda bildirilmiş bir sembole başvuru: değerin yazıldığı yere git.
        // Bu, sabit katlamadan önce denenir; aksi halde "const" bir alanın değeri
        // başvuru satırında çözülür ve değerin asıl yazıldığı satır kaybolur.
        if (symbol is ILocalSymbol or IFieldSymbol or IPropertySymbol
            && !CryptoTypeTable.IsFrameworkSymbol(symbol)
            && visited.Add(symbol)
            && FirstResolvable(StoredValues(symbol), depth, visited) is { } stored)
        {
            return stored;
        }

        if (symbol is IMethodSymbol method
            && unwrapped is InvocationExpressionSyntax
            && !CryptoTypeTable.IsFrameworkSymbol(method)
            && visited.Add(method)
            && FirstResolvable(ReturnedValues(method), depth, visited) is { } returned)
        {
            return returned;
        }

        // Enum üyeleri, literal değerler ve sabit katlanabilen ifadeler.
        var constant = model.GetConstantValue(expression, _cancellationToken);
        return constant is { HasValue: true, Value: { } value }
            ? new ResolvedConstant(value, unwrapped)
            : null;
    }

    private ResolvedConstant? FirstResolvable(
        IEnumerable<ExpressionSyntax> candidates,
        int depth,
        HashSet<ISymbol> visited)
    {
        foreach (var candidate in candidates)
        {
            if (Resolve(candidate, depth + 1, visited) is { } resolved)
            {
                return resolved;
            }
        }

        return null;
    }

    /// <summary>Sembole değer veren ifadeler: bildirim başlatıcısı ve atamalar.</summary>
    private IEnumerable<ExpressionSyntax> StoredValues(ISymbol symbol)
    {
        foreach (var reference in symbol.DeclaringSyntaxReferences)
        {
            var declaration = reference.GetSyntax(_cancellationToken);

            switch (declaration)
            {
                case VariableDeclaratorSyntax { Initializer.Value: { } initializer }:
                    yield return initializer;
                    break;

                case PropertyDeclarationSyntax property:
                    if (property.Initializer?.Value is { } propertyInitializer)
                    {
                        yield return propertyInitializer;
                    }

                    if (property.ExpressionBody?.Expression is { } propertyBody)
                    {
                        yield return propertyBody;
                    }

                    foreach (var returned in ReturnedExpressions(property.AccessorList))
                    {
                        yield return returned;
                    }

                    break;
            }

            // Alan/özellik sonradan atanıyorsa (ctor ya da başka bir metotta),
            // değeri bildiren tipin gövdesinde ara.
            foreach (var assigned in AssignedValues(symbol, declaration))
            {
                yield return assigned;
            }
        }
    }

    /// <summary>
    /// <paramref name="symbol"/>'e, bildirildiği tipin (ya da metodun) gövdesinde
    /// atanan değerler.
    /// </summary>
    private IEnumerable<ExpressionSyntax> AssignedValues(ISymbol symbol, SyntaxNode declaration)
    {
        var scope = (SyntaxNode?)declaration.FirstAncestorOrSelf<TypeDeclarationSyntax>()
            ?? declaration.FirstAncestorOrSelf<BaseMethodDeclarationSyntax>();

        if (scope is null)
        {
            yield break;
        }

        var model = _models.For(scope.SyntaxTree);
        if (model is null)
        {
            yield break;
        }

        foreach (var assignment in scope.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            var target = model.GetSymbolInfo(assignment.Left, _cancellationToken).Symbol;
            if (target is not null && SymbolEqualityComparer.Default.Equals(target, symbol))
            {
                yield return assignment.Right;
            }
        }
    }

    /// <summary>Kaynak kodda tanımlı bir metodun döndürdüğü ifadeler.</summary>
    private IEnumerable<ExpressionSyntax> ReturnedValues(IMethodSymbol method)
    {
        foreach (var reference in method.DeclaringSyntaxReferences)
        {
            if (reference.GetSyntax(_cancellationToken) is not MethodDeclarationSyntax declaration)
            {
                continue;
            }

            if (declaration.ExpressionBody?.Expression is { } expressionBody)
            {
                yield return expressionBody;
            }

            if (declaration.Body is { } body)
            {
                foreach (var statement in body.DescendantNodes().OfType<ReturnStatementSyntax>())
                {
                    if (statement.Expression is { } returned)
                    {
                        yield return returned;
                    }
                }
            }
        }
    }

    /// <summary>Çözümlenen sabit değer ve değerin yazıldığı ifade.</summary>
    internal readonly record struct ResolvedConstant(object Value, ExpressionSyntax Source);

    private static IEnumerable<ExpressionSyntax> ReturnedExpressions(AccessorListSyntax? accessors)
    {
        if (accessors is null)
        {
            yield break;
        }

        foreach (var accessor in accessors.Accessors)
        {
            if (accessor.ExpressionBody?.Expression is { } expressionBody)
            {
                yield return expressionBody;
            }

            if (accessor.Body is null)
            {
                continue;
            }

            foreach (var statement in accessor.Body.DescendantNodes().OfType<ReturnStatementSyntax>())
            {
                if (statement.Expression is { } returned)
                {
                    yield return returned;
                }
            }
        }
    }
}
