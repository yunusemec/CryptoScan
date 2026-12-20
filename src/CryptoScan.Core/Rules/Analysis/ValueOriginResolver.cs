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
        "System.Text.StringBuilder",
        // Özet alma değeri gizlemez: sabit bir girdinin özeti de sabittir.
        "System.Security.Cryptography.HashAlgorithm",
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
        "Clone",
        "ToString",
        "HashData",
        "HashDataAsync",
        "TryHashData",
        "ComputeHash",
        "ComputeHashAsync",
        "Select",
        "Take",
        "Skip",
        "Reverse");

    /// <summary>
    /// Tamponun <em>okunduğu</em> (yazılmadığı) parametre adları:
    /// <c>Buffer.BlockCopy(src, ..., dst, ...)</c>, <c>Array.Copy(sourceArray, ...)</c>,
    /// <c>TransformFinalBlock(inputBuffer, ...)</c>. Bunlar değeri üretmez, okur.
    /// </summary>
    private static readonly ImmutableHashSet<string> SourceParameterNames = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "src",
        "source",
        "sourceArray",
        "sourceIndex",
        "input",
        "inputBuffer",
        "plaintext",
        "plainText",
        "cipherText",
        "inArray");

    /// <summary>
    /// Tamponu tüketen (ona yazmayan) metot adları: yazma, gönderme, şifreleme,
    /// özet alma ve imzalama çağrılarına geçen tampon bir girdidir.
    /// </summary>
    private static readonly ImmutableHashSet<string> ConsumerMethodNames = ImmutableHashSet.Create(
        StringComparer.Ordinal,
        "Write",
        "WriteAsync",
        "Append",
        "AppendData",
        "Send",
        "SendAsync",
        "Encrypt",
        "Decrypt",
        "EncryptCbc",
        "DecryptCbc",
        "EncryptEcb",
        "DecryptEcb",
        "EncryptCfb",
        "DecryptCfb",
        "ComputeHash",
        "ComputeHashAsync",
        "HashData",
        "SignData",
        "SignHash",
        "VerifyData",
        "VerifyHash",
        "TransformBlock",
        "TransformFinalBlock",
        "Post",
        "Put",
        "Add",
        "Push",
        "Insert",
        "Enqueue");

    /// <summary>Tamponun içeriğini yerinde değiştiren çerçeve metotları.</summary>
    private static readonly ImmutableHashSet<string> MutatingMethodNames = ImmutableHashSet.Create(
        StringComparer.Ordinal,
        "Fill",
        "Clear",
        "Reverse",
        "Sort",
        "Shuffle",
        "TryWrite",
        "TryWriteBytes");

    private readonly RuleContext _context;
    private readonly ImmutableArray<INamedTypeSymbol> _passThroughTypes;
    private readonly HashSet<ISymbol> _visited = new(SymbolEqualityComparer.Default);

    /// <summary>İzlenmiş takma adlar (aynı tamponu gösteren yerel değişkenler).</summary>
    private readonly HashSet<ISymbol> _aliases = new(SymbolEqualityComparer.Default);

    /// <summary>Birleştirme parçalarına inilsin mi? (bkz. <see cref="Reset"/>)</summary>
    private bool _followConcatenation;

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
    public ImmutableArray<ValueOrigin> Resolve(
        ExpressionSyntax expression,
        SyntaxNode? sinkNode = null,
        bool followConcatenation = false)
    {
        Reset(followConcatenation);
        var results = new List<ValueOrigin>();
        ResolveExpression(expression, sinkNode, 0, results);
        return Normalize(results);
    }

    /// <summary>Bir sembole (yerel değişken, alan, özellik, parametre) yazılan değerlerin kaynakları.</summary>
    public ImmutableArray<ValueOrigin> ResolveSymbol(
        ISymbol symbol,
        SyntaxNode? sinkNode = null,
        bool followConcatenation = false)
    {
        Reset(followConcatenation);
        var results = new List<ValueOrigin>();
        ResolveSymbolProducers(symbol, sinkNode, 0, results);
        return Normalize(results);
    }

    /// <summary>
    /// <paramref name="followConcatenation"/>: birleştirme (<c>a + b</c>) parçalarına
    /// inilsin mi? CRY004 için gerekli — değer <c>"ak_" + new string(chars)</c> gibi
    /// kurulduğunda rastgeleliğin kaynağına parçalar üzerinden ulaşılır. CRY003 ise
    /// birleştirmeyi tek bir "montaj" kaynağı olarak görmek ister (bulgu, parçaların
    /// bildirim satırlarına değil anahtarın kurulduğu satıra konur), bu yüzden
    /// varsayılan kapalı.
    /// </summary>
    private void Reset(bool followConcatenation)
    {
        _visited.Clear();
        _aliases.Clear();
        _followConcatenation = followConcatenation;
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

            // "ak_" + new string(chars): parçalardan biri değeri getiriyor.
            case BinaryExpressionSyntax concatenation
                when _followConcatenation && concatenation.IsKind(SyntaxKind.AddExpression):
            {
                var before = results.Count;
                ResolveExpression(concatenation.Left, sink, depth + 1, results);
                ResolveExpression(concatenation.Right, sink, depth + 1, results);

                if (results.Count == before)
                {
                    results.Add(new ValueOrigin(concatenation, ValueOriginKind.Expression));
                }

                return;
            }

            // new string(chars): değer karakter dizisinden geliyor, nesne oluşturma
            // değeri taşıyor. (new string('x', 8) gibi sabit kurulumlar da izlenir.)
            case BaseObjectCreationExpressionSyntax creation
                when _context.SemanticModel.GetTypeInfo(creation, _context.CancellationToken).Type
                    is { SpecialType: SpecialType.System_String }:
            {
                var before = results.Count;

                foreach (var argument in creation.ArgumentList?.Arguments
                         ?? default(SeparatedSyntaxList<ArgumentSyntax>))
                {
                    var type = _context.SemanticModel
                        .GetTypeInfo(argument.Expression, _context.CancellationToken).Type;

                    if (KeyMaterial.CanCarrySecretValue(type))
                    {
                        ResolveExpression(argument.Expression, sink, depth + 1, results);
                    }
                }

                if (results.Count == before)
                {
                    results.Add(new ValueOrigin(creation, ValueOriginKind.Expression));
                }

                return;
            }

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
    /// değil içine giren sır taşıyan ifadedir.
    ///
    /// Özet çağrıları (<c>SHA256.HashData(x)</c>, <c>hash.ComputeHash(x)</c>) da bu
    /// kapsamdadır. Özet değeri geri döndürülemez ama <em>belirlenimcidir</em>: sabit
    /// bir girdinin özeti de sabittir, yani koda gömülü bir metinden türetilen anahtar
    /// gizli değildir. Girdi dışarıdan geliyorsa (parametre, ortam değişkeni) zincir
    /// orada kopar ve bulgu üretilmez. Yalnızca bilinen taşıyıcı tiplerin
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
        if (!IsValueCarrier(method))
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
            if (KeyMaterial.CanCarrySecretValue(type))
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
                // Alana/özelliğe yazma, onu tanımlayan tipin dışından da gelebilir:
                // nesne başlatıcı (new Envelope { Nonce = ... }) ve dışarıdan atamalar.
                // Bu yüzden kapsam, tipin bildirimi değil dosyanın tamamıdır.
                yield return _context.Root;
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
                    else if (IsElementWriteTarget(left, symbol))
                    {
                        results.Add(new ValueOrigin(assignment.Right, ValueOriginKind.ElementWrite));
                    }

                    break;
                }

                // buffer[i]++ / ++buffer[i]: eleman yerinde değiştiriliyor.
                case PostfixUnaryExpressionSyntax postfix
                    when postfix.IsKind(SyntaxKind.PostIncrementExpression)
                         || postfix.IsKind(SyntaxKind.PostDecrementExpression):
                    if (IsElementWriteTarget(ExpressionContext.Unwrap(postfix.Operand), symbol))
                    {
                        results.Add(new ValueOrigin(postfix, ValueOriginKind.ElementWrite));
                    }

                    break;

                case PrefixUnaryExpressionSyntax prefix
                    when prefix.IsKind(SyntaxKind.PreIncrementExpression)
                         || prefix.IsKind(SyntaxKind.PreDecrementExpression):
                    if (IsElementWriteTarget(ExpressionContext.Unwrap(prefix.Operand), symbol))
                    {
                        results.Add(new ValueOrigin(prefix, ValueOriginKind.ElementWrite));
                    }

                    break;

                // Span<byte> view = nonce;  /  var view = nonce.AsSpan();
                // Takma ad aynı tamponu gösterir: ona yazmak tamponu doldurur.
                case VariableDeclaratorSyntax { Initializer: { } aliasInitializer } declarator
                    when depth < MaxDepth
                         && IsReferenceToBuffer(aliasInitializer.Value, symbol)
                         && _context.SemanticModel.GetDeclaredSymbol(declarator, _context.CancellationToken)
                             is { } alias
                         && !SymbolEqualityComparer.Default.Equals(alias, symbol)
                         && _aliases.Add(alias):
                    ScanWrites(scope, alias, sink, depth + 1, results);
                    break;

                case InvocationExpressionSyntax invocation when !ReferenceEquals(invocation, sink):
                    ScanBufferArguments(invocation, symbol, sink, depth, results);
                    break;
            }
        }
    }

    /// <summary>
    /// Sembol bir çağrıya tampon olarak geçiyorsa, o çağrı değeri dolduruyor olabilir
    /// (<c>rng.NextBytes(buffer)</c>, <c>stream.Read(buffer, 0, n)</c>). Değeri
    /// <em>tüketen</em> çağrılar hariç tutulur: anahtar malzemesi parametreleri
    /// (<c>CreateEncryptor(rgbKey, rgbIV)</c>), kaynak tamponlar
    /// (<c>Buffer.BlockCopy(src, ...)</c>) ve yazma/şifreleme/özet çağrıları.
    /// Aksi halde sıfır bir IV, yalnızca başka bir çağrıya girdi olduğu için
    /// "doldurulmuş" sayılırdı. Çağrılan metot kaynak kodda tanımlıysa parametrenin
    /// gövde içindeki üreticilerine de inilir.
    /// </summary>
    private void ScanBufferArguments(
        InvocationExpressionSyntax invocation,
        ISymbol symbol,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        if (_context.SemanticModel.GetSymbolInfo(invocation, _context.CancellationToken).Symbol
            is not IMethodSymbol method)
        {
            return;
        }

        ScanReceiverWrite(invocation, method, symbol, sink, depth, results);

        foreach (var argument in invocation.ArgumentList.Arguments)
        {
            if (!IsReferenceToBuffer(argument.Expression, symbol))
            {
                continue;
            }

            // Çerçeve metodunun yazılabilir Span<T>/Memory<T> parametresi bir çıktı hedefidir
            // (SHA256.HashData(src, dst), HMACSHA256.HashData(key, src, dst)): girdiler
            // ReadOnlySpan olarak tanımlanır. Metodun adı tüketici listesinde olsa da (HashData)
            // hedef tampon doldurulmuş olur (T-007, açık 2). Ad değil parametre tipi esas (K-06).
            if (ArgumentBinding.Parameter(method, argument) is { } outputParameter
                && CryptoTypeTable.IsFrameworkSymbol(method)
                && IsWritableSpan(outputParameter.Type))
            {
                results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
                continue;
            }

            if (ArgumentBinding.Parameter(method, argument) is not { } parameter
                || KeyMaterial.IsCryptoKeyParameter(parameter)
                || SourceParameterNames.Contains(parameter.Name)
                || ConsumerMethodNames.Contains(method.Name)
                // Değer taşıyan dönüşümler (Convert.ToHexString, Encoding.GetBytes,
                // ToArray...) tamponu okur, doldurmaz.
                || IsValueCarrier(method))
            {
                continue;
            }

            if (parameter.RefKind is not (RefKind.Out or RefKind.Ref)
                && !KeyMaterial.IsMutableBufferType(parameter.Type))
            {
                continue;
            }

            // Kaynak koddaki metotta, gövdesinde parametreye gerçekten yazılıyorsa
            // üretici sayılır. Tamponu yalnızca okuyan yardımcılar (günlükleme,
            // doğrulama, serileştirme) değeri "doldurulmuş" göstermemeli; aksi halde
            // ctor'da ayrılıp hiç doldurulmayan bir IV, sadece bir yardımcıya
            // geçtiği için bildirilmez olurdu. Gövde bu dosyada değilse temkinli
            // davranılır. (Aynı ayrım alıcı konumunda da uygulanıyor.)
            // Arayüz ya da soyut üye: gövde uygulamalarda (T-007, açık 1). Görünen uygulamalar
            // parametreye yazıyorsa kaynakları (ör. Random.NextBytes) izlenir; uygulama
            // görünmüyorsa ya da başka dosyadaysa tampon "bilinmeyen yerde dolduruldu" sayılır.
            if (!CryptoTypeTable.IsFrameworkSymbol(method) && method.IsAbstract)
            {
                var before = results.Count;
                var unknown = true;
                foreach (var implementation in Implementations(method))
                {
                    if (parameter.Ordinal >= implementation.Parameters.Length)
                    {
                        continue;
                    }

                    if (!HasBodyInThisTree(implementation))
                    {
                        continue;
                    }

                    unknown = false;
                    ResolveSymbolProducers(implementation.Parameters[parameter.Ordinal], sink, depth + 1, results);
                }

                if (results.Count > before || unknown)
                {
                    results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
                }

                continue;
            }

            if (!CryptoTypeTable.IsFrameworkSymbol(method))
            {
                var before = results.Count;
                ResolveSymbolProducers(parameter, sink, depth + 1, results);

                if (results.Count > before || !HasBodyInThisTree(method))
                {
                    results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
                }

                continue;
            }

            results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
        }
    }

    /// <summary>
    /// Metot, değeri taşıyan bir dönüşüm mü? (<c>Encoding.GetBytes</c>,
    /// <c>Convert.ToHexString</c>, <c>SHA256.HashData</c>, <c>span.ToArray</c>...)
    /// Böyle bir çağrı girdisini okur: ne değerin kaynağıdır ne de tamponu doldurur.
    /// </summary>
    private bool IsValueCarrier(IMethodSymbol method)
        => PassThroughMethodNames.Contains(method.Name)
           && CryptoTypeTable.IsFrameworkSymbol(method)
           && CryptoTypeTable.MatchFamily(method.ContainingType, _passThroughTypes) is not null;

    /// <summary>Soyut ya da arayüz metodunun kaynak koddaki uygulamaları (aynı derleme).</summary>
    private IEnumerable<IMethodSymbol> Implementations(IMethodSymbol method)
    {
        var target = method.OriginalDefinition;
        foreach (var candidate in _context.Compilation.GetSymbolsWithName(method.Name, SymbolFilter.Member, _context.CancellationToken)
                     .OfType<IMethodSymbol>())
        {
            if (candidate.IsAbstract || SymbolEqualityComparer.Default.Equals(candidate, target))
            {
                continue;
            }

            if (target.ContainingType.TypeKind == TypeKind.Interface)
            {
                if (candidate.ContainingType.FindImplementationForInterfaceMember(target) is IMethodSymbol implemented
                    && SymbolEqualityComparer.Default.Equals(implemented.OriginalDefinition, candidate.OriginalDefinition))
                {
                    yield return candidate;
                }

                continue;
            }

            for (var overridden = candidate.OverriddenMethod; overridden is not null; overridden = overridden.OverriddenMethod)
            {
                if (SymbolEqualityComparer.Default.Equals(overridden.OriginalDefinition, target))
                {
                    yield return candidate;
                    break;
                }
            }
        }
    }

    private static bool IsWritableSpan(ITypeSymbol type)
        => type is INamedTypeSymbol { IsGenericType: true, Name: "Span" or "Memory" } named
           && named.ContainingNamespace?.ToDisplayString() == "System";

    /// <summary>Metodun gövdesi bu dosyada mı? (Değilse yazıp yazmadığı görülemez.)</summary>
    private bool HasBodyInThisTree(IMethodSymbol method)
    {
        foreach (var reference in method.DeclaringSyntaxReferences)
        {
            if (reference.SyntaxTree == _context.Tree)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Tampon <em>alıcı</em> konumunda da doldurulabilir: <c>nonce.FillRandom()</c>
    /// (kaynak koddaki uzantı metodu, alıcı aslında ilk parametredir) ya da
    /// <c>span.Fill(0)</c> / <c>span.Clear()</c> gibi yerinde değiştirenler.
    /// Kaynak koddaki uzantılarda, gövdesinde gerçekten yazma bulunursa üretici
    /// sayılır; böylece tamponu yalnızca okuyan uzantılar (<c>nonce.ToHex()</c>)
    /// değeri "doldurulmuş" göstermez.
    /// </summary>
    private void ScanReceiverWrite(
        InvocationExpressionSyntax invocation,
        IMethodSymbol method,
        ISymbol symbol,
        SyntaxNode? sink,
        int depth,
        List<ValueOrigin> results)
    {
        if (ExpressionContext.SplitInvocation(invocation).Receiver is not { } receiver
            || !IsReferenceToBuffer(receiver, symbol))
        {
            return;
        }

        // StringBuilder'a ekleme: değer builder'ın içine yazılıyor.
        // (Append, ConsumerMethodNames içinde olduğu için bu dal önce gelmeli.)
        if (IsStringBuilderWrite(method))
        {
            results.Add(new ValueOrigin(invocation, ValueOriginKind.ElementWrite));
            return;
        }

        if (ConsumerMethodNames.Contains(method.Name)
            || PassThroughMethodNames.Contains(method.Name))
        {
            return;
        }

        if (method is { MethodKind: MethodKind.ReducedExtension, ReducedFrom: { } reducedFrom })
        {
            if (reducedFrom.Parameters.Length == 0
                || !KeyMaterial.IsMutableBufferType(reducedFrom.Parameters[0].Type))
            {
                return;
            }

            if (CryptoTypeTable.IsFrameworkSymbol(reducedFrom))
            {
                if (MutatingMethodNames.Contains(method.Name))
                {
                    results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
                }

                return;
            }

            var before = results.Count;
            ResolveSymbolProducers(reducedFrom.Parameters[0], sink, depth + 1, results);

            if (results.Count > before || reducedFrom.DeclaringSyntaxReferences.IsEmpty)
            {
                results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
            }

            return;
        }

        // span.Fill(0), span.Clear(): alıcının içeriğini değiştiren örnek metotlar.
        if (MutatingMethodNames.Contains(method.Name)
            && KeyMaterial.IsMutableBufferType(method.ContainingType))
        {
            results.Add(new ValueOrigin(invocation, ValueOriginKind.BufferWrite));
        }
    }

    /// <summary>sb.Append(...) / Insert / Replace: değer StringBuilder'ın içine yazılıyor.</summary>
    private static bool IsStringBuilderWrite(IMethodSymbol method)
        => method.ContainingType is { Name: "StringBuilder" } builder
           && builder.ContainingNamespace?.ToDisplayString() == "System.Text"
           && (method.Name.StartsWith("Append", StringComparison.Ordinal)
               || method.Name is "Insert" or "Replace");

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

    /// <summary>İfade, sembolün bir elemanına yazıyor mu? (<c>buffer[i]</c>, <c>buffer.AsSpan()[i]</c>)</summary>
    private bool IsElementWriteTarget(ExpressionSyntax expression, ISymbol symbol)
        => expression is ElementAccessExpressionSyntax elementAccess
           && IsReferenceToBuffer(elementAccess.Expression, symbol);

    private bool IsReferenceTo(ExpressionSyntax expression, ISymbol symbol)
        => SymbolEqualityComparer.Default.Equals(
            _context.SemanticModel.GetSymbolInfo(expression, _context.CancellationToken).Symbol,
            symbol);

    /// <summary>
    /// İfade, sembolün kendisine ya da içeriğine açılan bir görünüme mi işaret ediyor?
    /// <c>RandomNumberGenerator.Fill(nonce.AsSpan())</c> çağrısı <c>nonce</c>'u doldurur:
    /// <c>AsSpan</c>/<c>AsMemory</c>/<c>Slice</c> tamponun kopyası değil, üzerine
    /// yazılabilen bir penceresidir.
    /// </summary>
    private bool IsReferenceToBuffer(ExpressionSyntax expression, ISymbol symbol)
    {
        var current = ExpressionContext.Unwrap(expression);

        for (var depth = 0; depth < 3; depth++)
        {
            if (IsReferenceTo(current, symbol))
            {
                return true;
            }

            switch (current)
            {
                case InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax access }
                    when access.Name.Identifier.ValueText is "AsSpan" or "AsMemory" or "Slice":
                    current = ExpressionContext.Unwrap(access.Expression);
                    continue;

                case MemberAccessExpressionSyntax { Name.Identifier.ValueText: "Span" or "Memory" } member:
                    current = ExpressionContext.Unwrap(member.Expression);
                    continue;

                default:
                    return false;
            }
        }

        return false;
    }

    private static bool HasValues(InitializerExpressionSyntax? initializer)
        => initializer is { Expressions.Count: > 0 };
}
