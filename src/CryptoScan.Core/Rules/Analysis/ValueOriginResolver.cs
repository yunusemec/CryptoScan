using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules.Analysis;

/// <summary>Bir kaynağın değeri nasıl ürettiği.</summary>
public enum ValueOriginKind
{
    /// <summary>Değerin kendisi: literal, dizi oluşturma, çağrı sonucu...</summary>
    Expression,

    /// <summary>Değer listesi olmayan tampon ayırma (<c>new byte[16]</c>): içeriği henüz tanımsız.</summary>
    Allocation,

    /// <summary>Tamponu dolduran çağrı (<c>rng.NextBytes(buffer)</c>, <c>stream.Read(buffer, ...)</c>).</summary>
    BufferWrite,

    /// <summary>Dizi elemanına yazma (<c>buffer[i] = ...</c>); düğüm, atanan değerdir.</summary>
    ElementWrite,
}

/// <summary>Bir değerin geriye doğru izlenmesiyle bulunan tek bir kaynak.</summary>
public sealed record ValueOrigin(SyntaxNode Node, ValueOriginKind Kind);

/// <summary>
/// Bir ifadenin değerini geriye doğru izler: yerel değişken, alan, özellik, sabit
/// ve aynı derlemedeki metot dönüşleri üzerinden değerin <em>kaynağına</em> gider.
/// CLAUDE.md'deki konum sözleşmesi bunu gerektiriyor: bulgu, değerin kullanıldığı
/// satıra değil, üretildiği satıra konur.
///
/// Tam veri akışı analizi değildir; izlenen yollar:
///   - bildirimdeki başlatıcı (<c>var key = ...;</c>, <c>const string K = "...";</c>),
///   - kapsam içindeki atamalar (<c>key = ...;</c>) ve eleman yazmaları (<c>key[i] = ...</c>),
///   - tamponu dolduran çağrılar (<c>rng.NextBytes(key)</c>) — anahtar malzemesi
///     parametreleri hariç, çünkü onlar değeri tüketir, üretmez,
///   - kaynak kodda tanımlı metotların <c>return</c> ifadeleri,
///   - değeri taşıyan dönüşümler (<c>Encoding.UTF8.GetBytes(s)</c>,
///     <c>Convert.FromBase64String(s)</c>, <c>s.ToCharArray()</c>).
///
/// Parametreler dışarıdan gelir ve kaynak sayılmaz: ortamdan/yapılandırmadan
/// gelen anahtarlar bu yüzden bulgu üretmez.
/// </summary>
public sealed class ValueOriginResolver
{
    private const int MaxDepth = 8;

    /// <summary>Değeri taşıyan (dönüştüren ama içeriğini belirlemeyen) tiplerin metadata adları.</summary>
    private static readonly ImmutableArray<string> PassThroughTypeNames = ImmutableArray.Create(
        "System.Text.Encoding",
        "System.Convert",
        "System.BitConverter",
        "System.String",
        "System.MemoryExtensions",
        "System.Array",
        "System.Linq.Enumerable",
        "System.Span`1",
        "System.ReadOnlySpan`1",
        "System.Memory`1",
        "System.ReadOnlyMemory`1");

    private static readonly ImmutableHashSet<string> PassThroughMethodNames = ImmutableHashSet.Create(
        StringComparer.Ordinal,
        "GetBytes",
        "GetString",
        "GetChars",
        "FromBase64String",
        "ToBase64String",
        "FromHexString",
        "ToHexString",
        "ToCharArray",
        "ToArray",
        "AsSpan",
        "AsMemory",
        "Substring",
        "Trim",
        "TrimStart",
        "TrimEnd",
        "ToLower",
        "ToLowerInvariant",
        "ToUpper",
        "ToUpperInvariant",
        "Replace",
        "PadLeft",
        "PadRight",
        "Concat",
        "Join",
        "Clone");

    private readonly RuleContext _context;
    private readonly ImmutableArray<INamedTypeSymbol> _passThroughTypes;
    private readonly HashSet<ISymbol> _visited = new(SymbolEqualityComparer.Default);

    public ValueOriginResolver(RuleContext context)
    {
        _context = context;

        var table = CryptoTypeTable.For(context.Compilation);
        var builder = ImmutableArray.CreateBuilder<INamedTypeSymbol>();
        foreach (var name in PassThroughTypeNames)
        {
            if (table.Type(name) is { } symbol)
            {
                builder.Add(symbol);
            }
        }

        _passThroughTypes = builder.ToImmutable();
    }

    /// <summary>
    /// <paramref name="expression"/> değerinin kaynaklarını bulur.
    /// <paramref name="sinkNode"/> verilirse (değerin tüketildiği çağrı), o çağrı
    /// tampon dolduran bir üretici sayılmaz.
    /// </summary>
    public ImmutableArray<ValueOrigin> Resolve(ExpressionSyntax expression, SyntaxNode? sinkNode = null)
    {
        _visited.Clear();
        var results = new List<ValueOrigin>();
        ResolveExpression(expression, sinkNode, 0, results);
        return Normalize(results);
    }

    /// <summary>Bir sembole (yerel değişken, alan, özellik, parametre) yazılan değerlerin kaynakları.</summary>
    public ImmutableArray<ValueOrigin> ResolveSymbol(ISymbol symbol, SyntaxNode? sinkNode = null)
    {
        _visited.Clear();
        var results = new List<ValueOrigin>();
        ResolveSymbolProducers(symbol, sinkNode, 0, results);
        return Normalize(results);
    }

    /// <summary>
    /// Sonuçları ayıklar: başka dosyadaki düğümler (konum bu dosyada bildirilemez),
    /// mükerrer düğümler ve — başka bir üretici varsa — içeriği belirlenmemiş
    /// tampon ayırmaları listeden düşer. Böylece <c>new byte[16]</c> yalnızca
    /// gerçekten hiç doldurulmadığında "tümü sıfır" olarak değerlendirilir.
    /// </summary>
    private ImmutableArray<ValueOrigin> Normalize(List<ValueOrigin> results)
    {
        var filtered = results
            .Where(origin => origin.Node.SyntaxTree == _context.Tree)
            .ToList();

        var hasRealProducer = filtered.Any(origin => origin.Kind != ValueOriginKind.Allocation);
        var seen = new HashSet<SyntaxNode>();
        var builder = ImmutableArray.CreateBuilder<ValueOrigin>();

        foreach (var origin in filtered)
        {
            if (hasRealProducer && origin.Kind == ValueOriginKind.Allocation)
            {
                continue;
            }

            if (seen.Add(origin.Node))
            {
                builder.Add(origin);
            }
        }

        return builder.ToImmutable();
    }

    private void ResolveExpression(
        ExpressionSyntax expression,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        _context.CancellationToken.ThrowIfCancellationRequested();

        var current = ExpressionContext.Unwrap(expression);

        if (depth > MaxDepth)
        {
            results.Add(new ValueOrigin(current, ValueOriginKind.Expression));
            return;
        }

        switch (current)
        {
            case ConditionalExpressionSyntax conditional:
                ResolveExpression(conditional.WhenTrue, sink, depth + 1, results);
                ResolveExpression(conditional.WhenFalse, sink, depth + 1, results);
                return;

            case BinaryExpressionSyntax coalesce when coalesce.IsKind(SyntaxKind.CoalesceExpression):
                ResolveExpression(coalesce.Left, sink, depth + 1, results);
                ResolveExpression(coalesce.Right, sink, depth + 1, results);
                return;

            case SwitchExpressionSyntax switchExpression:
                foreach (var arm in switchExpression.Arms)
                {
                    ResolveExpression(arm.Expression, sink, depth + 1, results);
                }

                return;

            case ArrayCreationExpressionSyntax array:
                results.Add(new ValueOrigin(array, HasValues(array.Initializer)
                    ? ValueOriginKind.Expression
                    : ValueOriginKind.Allocation));
                return;

            case StackAllocArrayCreationExpressionSyntax stackAlloc:
                results.Add(new ValueOrigin(stackAlloc, HasValues(stackAlloc.Initializer)
                    ? ValueOriginKind.Expression
                    : ValueOriginKind.Allocation));
                return;

            case InvocationExpressionSyntax invocation:
                ResolveInvocation(invocation, sink, depth, results);
                return;

            case IdentifierNameSyntax or MemberAccessExpressionSyntax:
                ResolveReference(current, sink, depth, results);
                return;

            default:
                results.Add(new ValueOrigin(current, ValueOriginKind.Expression));
                return;
        }
    }

    private void ResolveReference(
        ExpressionSyntax reference,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        var symbol = _context.SemanticModel.GetSymbolInfo(reference, _context.CancellationToken).Symbol;

        switch (symbol)
        {
            // Parametre dışarıdan gelir: ortamdan/çağrandan gelen değer kaynak sayılmaz.
            case IParameterSymbol:
                return;

            case ILocalSymbol or IFieldSymbol or IPropertySymbol:
            {
                var before = results.Count;
                ResolveSymbolProducers(symbol, sink, depth + 1, results);

                if (results.Count == before && CryptoTypeTable.IsFrameworkSymbol(symbol))
                {
                    // Encoding.UTF8, HashAlgorithmName.SHA1 gibi çerçeve üyeleri: değerin kendisi.
                    results.Add(new ValueOrigin(reference, ValueOriginKind.Expression));
                }

                return;
            }

            default:
                results.Add(new ValueOrigin(reference, ValueOriginKind.Expression));
                return;
        }
    }

    private void ResolveInvocation(
        InvocationExpressionSyntax invocation,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        if (_context.SemanticModel.GetSymbolInfo(invocation, _context.CancellationToken).Symbol
            is IMethodSymbol method)
        {
            if (TryResolvePassThrough(invocation, method, sink, depth, results))
            {
                return;
            }

            if (!CryptoTypeTable.IsFrameworkSymbol(method) && _visited.Add(method))
            {
                var before = results.Count;

                foreach (var returned in ReturnedExpressions(method))
                {
                    ResolveExpression(returned, sink, depth + 1, results);
                }

                if (results.Count > before)
                {
                    return;
                }
            }
        }

        results.Add(new ValueOrigin(invocation, ValueOriginKind.Expression));
    }

    /// <summary>
    /// <c>Encoding.UTF8.GetBytes(secret)</c>, <c>Convert.FromBase64String(secret)</c>,
    /// <c>secret.ToCharArray()</c> gibi çağrılar değeri taşır: kaynak, çağrının kendisi
    /// değil içine giren sır taşıyan ifadedir. Yalnızca bilinen taşıyıcı tiplerin
    /// metotları ve yalnızca sır taşıyabilen tipteki argümanlar/alıcı izlenir; böylece
    /// <c>RandomNumberGenerator.GetBytes(32)</c> gibi aynı ada sahip üreticiler
    /// yanlışlıkla şeffaflaştırılmaz.
    /// </summary>
    private bool TryResolvePassThrough(
        InvocationExpressionSyntax invocation,
        IMethodSymbol method,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        if (!PassThroughMethodNames.Contains(method.Name)
            || !CryptoTypeTable.IsFrameworkSymbol(method)
            || CryptoTypeTable.MatchFamily(method.ContainingType, _passThroughTypes) is null)
        {
            return false;
        }

        var candidates = new List<ExpressionSyntax>();

        if (ExpressionContext.SplitInvocation(invocation).Receiver is { } receiver)
        {
            candidates.Add(receiver);
        }

        if (invocation.ArgumentList is { } argumentList)
        {
            candidates.AddRange(argumentList.Arguments.Select(argument => argument.Expression));
        }

        var before = results.Count;

        foreach (var candidate in candidates)
        {
            var type = _context.SemanticModel.GetTypeInfo(candidate, _context.CancellationToken).Type;

            // Sır taşıyabilen tipler izlenir; uzunluk/indeks gibi sayısal
            // argümanlar izlenmez, yoksa her sabit sayı "gömülü sır" sanılırdı.
            if (KeyMaterial.IsSecretCarryingType(type))
            {
                ResolveExpression(candidate, sink, depth + 1, results);
            }
        }

        if (results.Count == before)
        {
            results.Add(new ValueOrigin(invocation, ValueOriginKind.Expression));
        }

        return true;
    }

    private void ResolveSymbolProducers(
        ISymbol symbol,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        if (depth > MaxDepth || !_visited.Add(symbol))
        {
            return;
        }

        foreach (var reference in symbol.DeclaringSyntaxReferences)
        {
            var node = reference.GetSyntax(_context.CancellationToken);
            if (node.SyntaxTree != _context.Tree)
            {
                continue;
            }

            switch (node)
            {
                case VariableDeclaratorSyntax { Initializer: { } initializer }:
                    ResolveExpression(initializer.Value, sink, depth + 1, results);
                    break;

                case PropertyDeclarationSyntax property:
                    if (property.Initializer is { } propertyInitializer)
                    {
                        ResolveExpression(propertyInitializer.Value, sink, depth + 1, results);
                    }
                    else if (property.ExpressionBody is { } propertyBody)
                    {
                        ResolveExpression(propertyBody.Expression, sink, depth + 1, results);
                    }

                    break;
            }
        }

        foreach (var scope in ScopesFor(symbol))
        {
            ScanWrites(scope, symbol, sink, depth, results);
        }
    }

    /// <summary>Sembole yazma yapılabilecek sözdizimi bölgeleri.</summary>
    private IEnumerable<SyntaxNode> ScopesFor(ISymbol symbol)
    {
        switch (symbol)
        {
            case ILocalSymbol or IParameterSymbol:
                foreach (var reference in symbol.DeclaringSyntaxReferences)
                {
                    var node = reference.GetSyntax(_context.CancellationToken);
                    if (node.SyntaxTree != _context.Tree)
                    {
                        continue;
                    }

                    var scope = node.Ancestors().FirstOrDefault(ancestor =>
                        ancestor is BaseMethodDeclarationSyntax
                            or AccessorDeclarationSyntax
                            or LocalFunctionStatementSyntax
                            or AnonymousFunctionExpressionSyntax
                            or PropertyDeclarationSyntax
                            or CompilationUnitSyntax);

                    if (scope is not null)
                    {
                        yield return scope;
                    }
                }

                break;

            case IFieldSymbol or IPropertySymbol:
                if (symbol.ContainingType is { } containingType)
                {
                    foreach (var reference in containingType.DeclaringSyntaxReferences)
                    {
                        var node = reference.GetSyntax(_context.CancellationToken);
                        if (node.SyntaxTree == _context.Tree)
                        {
                            yield return node;
                        }
                    }
                }

                break;
        }
    }

    private void ScanWrites(
        SyntaxNode scope,
        ISymbol symbol,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        foreach (var node in scope.DescendantNodes())
        {
            _context.CancellationToken.ThrowIfCancellationRequested();

            switch (node)
            {
                case AssignmentExpressionSyntax assignment:
                {
                    var left = ExpressionContext.Unwrap(assignment.Left);

                    if (IsReferenceTo(left, symbol))
                    {
                        if (assignment.IsKind(SyntaxKind.SimpleAssignmentExpression))
                        {
                            ResolveExpression(assignment.Right, sink, depth + 1, results);
                        }
                        else
                        {
                            results.Add(new ValueOrigin(assignment, ValueOriginKind.Expression));
                        }
                    }
                    else if (left is ElementAccessExpressionSyntax elementAccess
                             && IsReferenceTo(ExpressionContext.Unwrap(elementAccess.Expression), symbol))
                    {
                        results.Add(new ValueOrigin(assignment.Right, ValueOriginKind.ElementWrite));
                    }

                    break;
                }

                case InvocationExpressionSyntax invocation when !ReferenceEquals(invocation, sink):
                    ScanBufferArguments(invocation, symbol, sink, depth, results);
                    break;
            }
        }
    }

    /// <summary>
    /// Sembol bir çağrıya tampon olarak geçiyorsa, o çağrı değeri dolduruyor olabilir
    /// (<c>rng.NextBytes(buffer)</c>, <c>stream.Read(buffer, 0, n)</c>). Anahtar
    /// malzemesi parametreleri (<c>CreateEncryptor(rgbKey, rgbIV)</c>) hariç tutulur:
    /// onlar değeri tüketir. Çağrılan metot kaynak kodda tanımlıysa parametrenin
    /// gövde içindeki üreticilerine de inilir.
    /// </summary>
    private void ScanBufferArguments(
        InvocationExpressionSyntax invocation,
        ISymbol symbol,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        if (invocation.ArgumentList.Arguments.Count == 0
            || _context.SemanticModel.GetSymbolInfo(invocation, _context.CancellationToken).Symbol
                is not IMethodSymbol method)
        {
            return;
        }

        foreach (var argument in invocation.ArgumentList.Arguments)
        {
            if (!IsReferenceTo(ExpressionContext.Unwrap(argument.Expression), symbol))
            {
                continue;
            }

            if (ArgumentBinding.Parameter(method, argument) is not { } parameter
                || KeyMaterial.IsCryptoKeyParameter(parameter))
            {
                continue;
            }

            if (parameter.RefKind is not (RefKind.Out or RefKind.Ref)
                && !KeyMaterial.IsMutableBufferType(parameter.Type))
            {
                continue;
            }

            if (!CryptoTypeTable.IsFrameworkSymbol(method))
            {
                ResolveSymbolProducers(parameter, sink, depth + 1, results);
            }

            results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
        }
    }

    private IEnumerable<ExpressionSyntax> ReturnedExpressions(IMethodSymbol method)
    {
        foreach (var reference in method.DeclaringSyntaxReferences)
        {
            var node = reference.GetSyntax(_context.CancellationToken);
            if (node.SyntaxTree != _context.Tree)
            {
                continue;
            }

            switch (node)
            {
                case MethodDeclarationSyntax { ExpressionBody: { } expressionBody }:
                    yield return expressionBody.Expression;
                    break;

                case MethodDeclarationSyntax { Body: { } body }:
                    foreach (var returned in ReturnsIn(body))
                    {
                        yield return returned;
                    }

                    break;

                case LocalFunctionStatementSyntax { ExpressionBody: { } localExpressionBody }:
                    yield return localExpressionBody.Expression;
                    break;

                case LocalFunctionStatementSyntax { Body: { } localBody }:
                    foreach (var returned in ReturnsIn(localBody))
                    {
                        yield return returned;
                    }

                    break;

                case AccessorDeclarationSyntax accessor:
                    if (accessor.ExpressionBody is { } accessorExpression)
                    {
                        yield return accessorExpression.Expression;
                    }
                    else if (accessor.Body is { } accessorBody)
                    {
                        foreach (var returned in ReturnsIn(accessorBody))
                        {
                            yield return returned;
                        }
                    }

                    break;
            }
        }
    }

    private static IEnumerable<ExpressionSyntax> ReturnsIn(SyntaxNode body)
        => body.DescendantNodes(descendant => descendant is not AnonymousFunctionExpressionSyntax
                and not LocalFunctionStatementSyntax)
            .OfType<ReturnStatementSyntax>()
            .Select(statement => statement.Expression)
            .Where(expression => expression is not null)
            .Select(expression => expression!);

    private bool IsReferenceTo(ExpressionSyntax expression, ISymbol symbol)
        => SymbolEqualityComparer.Default.Equals(
            _context.SemanticModel.GetSymbolInfo(expression, _context.CancellationToken).Symbol,
            symbol);

    private static bool HasValues(InitializerExpressionSyntax? initializer)
        => initializer is { Expressions.Count: > 0 };
}
