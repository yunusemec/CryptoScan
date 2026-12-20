using System.Collections.Immutable;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules;

/// <summary>
/// CRY003 — Koda gömülü anahtar/IV.
///
/// İki yoldan bakar:
///
/// 1. <b>Hedef üzerinden.</b> Anahtar malzemesinin kullanıldığı yerler
///    (<see cref="KeyMaterial"/>: <c>aes.Key</c>, <c>aes.IV</c>,
///    <c>new HMACSHA256(key)</c>, <c>CreateEncryptor(rgbKey, rgbIV)</c>,
///    <c>new Rfc2898DeriveBytes(password, salt, ...)</c>) bulunur, oraya giden değer
///    <see cref="ValueOriginResolver"/> ile geriye izlenir ve kaynağı koda gömülü bir
///    değerse bildirilir. Bulgu, değerin kullanıldığı satıra değil tanımlandığı
///    satıra konur — CLAUDE.md'deki konum sözleşmesi bu.
///
/// 2. <b>Bildirim üzerinden.</b> Kriptografiye dokunan dosyalarda, adı anahtar
///    malzemesi belirten alan/özellik/metot bildirimleri (<c>const string Key</c>,
///    <c>static readonly byte[] Iv</c>, <c>byte[] GetKey() => ...</c>) değerleri
///    sabitse bildirilir; anahtar bu dosyada bir kripto API'sine bağlanmasa da
///    koda gömülmüş olur.
///
/// Gömülü sayılan değerler: sabit string/char; değer listesi olan dizi
/// (<c>new byte[] { ... }</c>, <c>[1, 2, 3]</c>); sabit değerden türetilenler
/// (<c>Encoding.UTF8.GetBytes("...")</c>, <c>Convert.FromBase64String("...")</c>,
/// <c>"..."u8</c>); parçalarının tamamı sabit olan birleştirmeler
/// (<c>Prefix + Suffix</c>, <c>string.Concat(...)</c>, <c>$"{A}{B}"</c>); boş değerler
/// (<c>string.Empty</c>, <c>Array.Empty&lt;byte&gt;()</c>) ve hiç doldurulmayan
/// tampon (<c>new byte[16]</c>) — son ikisi "tahmin edilebilir" olarak.
///
/// Gömülü <em>sayılmayanlar</em>: parametreyle, ortam değişkeniyle, yapılandırmayla
/// ya da dosyadan gelen değerler ve <c>RandomNumberGenerator</c> ile üretilenler.
/// </summary>
public sealed class HardcodedSecretRule : ICryptoRule
{
    /// <summary>Gömülü değerin niteliği.</summary>
    private enum SecretKind
    {
        /// <summary>Değer kaynak kodda sabit yazılmış.</summary>
        Literal,

        /// <summary>Değer boş ya da hiç doldurulmamış: tahmin edilebilir.</summary>
        PredictableZero,

        /// <summary>Değer herkesçe bilinebilen parçalardan (makine adı, tarih, sabit metin) kuruluyor.</summary>
        PublicParts,
    }

    /// <summary>Birleştirmeyi çözerken sonsuz döngüye girmemek için derinlik sınırı.</summary>
    private const int MaxAssemblyDepth = 4;

    public string RuleId => "CRY003";

    public string Title => "Koda gömülü anahtar/IV";

    public Severity DefaultSeverity => Severity.Critical;

    public void Analyze(RuleContext context)
    {
        var sinks = KeyMaterial.Collect(context);
        var resolver = new ValueOriginResolver(context);

        foreach (var sink in sinks)
        {
            var sinkLine = LineOf(sink.SinkNode);

            foreach (var origin in resolver.Resolve(sink.Value, sink.SinkNode))
            {
                if (Classify(context, resolver, origin) is not { } kind)
                {
                    continue;
                }

                var originLine = LineOf(origin.Node);

                context.ReportOnce(
                    origin.Node,
                    SinkMessage(kind, sink.Target),
                    sink.Algorithm,
                    SeverityOf(kind),
                    originLine == sinkLine ? null : new[] { sinkLine });
            }
        }

        // Kriptografi yapmayan dosyalarda "key"/"secret" adlı metin sabitleri genellikle
        // başlık/uç nokta/önbellek anahtarı olur; metin değerleri bu yüzden yalnızca
        // kriptografiye dokunan dosyalarda bildirilir. Bayt/karakter dizisi biçimindeki
        // anahtar malzemesi (anahtar sağlayıcı sınıfları) her dosyada bildirilir:
        // "Key" adlı bir byte[] sabitinin kriptografi dışı bir anlamı yok.
        ReportDeclaredSecrets(context, resolver, binaryOnly: sinks.Length == 0 && !ImportsCryptography(context));
    }

    /// <summary>
    /// Adı anahtar malzemesi belirten alan/özellik/metot bildirimleri.
    /// <paramref name="binaryOnly"/> ise yalnızca bayt/karakter dizisi tipindeki
    /// bildirimler incelenir (bkz. çağıran yerdeki gerekçe).
    /// </summary>
    private void ReportDeclaredSecrets(RuleContext context, ValueOriginResolver resolver, bool binaryOnly)
    {
        foreach (var node in context.Root.DescendantNodes())
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            switch (node)
            {
                case FieldDeclarationSyntax field:
                    foreach (var declarator in field.Declaration.Variables)
                    {
                        if (context.SemanticModel.GetDeclaredSymbol(declarator, context.CancellationToken)
                            is IFieldSymbol symbol)
                        {
                            ReportDeclaration(
                                context,
                                resolver,
                                declarator.Identifier.ValueText,
                                symbol.Type,
                                binaryOnly,
                                () => resolver.ResolveSymbol(symbol));
                        }
                    }

                    break;

                case PropertyDeclarationSyntax property:
                    if (context.SemanticModel.GetDeclaredSymbol(property, context.CancellationToken)
                        is IPropertySymbol propertySymbol)
                    {
                        ReportDeclaration(
                            context,
                            resolver,
                            property.Identifier.ValueText,
                            propertySymbol.Type,
                            binaryOnly,
                            () => resolver.ResolveSymbol(propertySymbol));
                    }

                    break;

                // byte[] GetKey() => Convert.FromBase64String("..."); gibi sağlayıcılar:
                // anahtar bu dosyada kullanılmasa da koda gömülüdür.
                case MethodDeclarationSyntax method:
                    if (context.SemanticModel.GetDeclaredSymbol(method, context.CancellationToken)
                        is IMethodSymbol methodSymbol)
                    {
                        ReportDeclaration(
                            context,
                            resolver,
                            method.Identifier.ValueText,
                            methodSymbol.ReturnType,
                            binaryOnly,
                            () => ReturnedOrigins(resolver, method));
                    }

                    break;
            }
        }
    }

    private void ReportDeclaration(
        RuleContext context,
        ValueOriginResolver resolver,
        string name,
        ITypeSymbol type,
        bool binaryOnly,
        Func<ImmutableArray<ValueOrigin>> origins)
    {
        if (!KeyMaterial.IsEmbeddedSecretName(name) || !KeyMaterial.IsSecretCarryingType(type))
        {
            return;
        }

        if (binaryOnly && type is not IArrayTypeSymbol)
        {
            return;
        }

        foreach (var origin in origins())
        {
            if (Classify(context, resolver, origin) is not { } kind
                || !IsConvincingSecret(context, origin, kind))
            {
                continue;
            }

            context.ReportOnce(
                origin.Node,
                DeclarationMessage(kind, name),
                severity: SeverityOf(kind));
        }
    }

    private static ImmutableArray<ValueOrigin> ReturnedOrigins(
        ValueOriginResolver resolver,
        MethodDeclarationSyntax method)
    {
        var builder = ImmutableArray.CreateBuilder<ValueOrigin>();

        foreach (var returned in ReturnedExpressions(method))
        {
            builder.AddRange(resolver.Resolve(returned));
        }

        return builder.ToImmutable();
    }

    /// <summary>Kaynak, koda gömülü bir değer mi?</summary>
    private static SecretKind? Classify(
        RuleContext context,
        ValueOriginResolver resolver,
        ValueOrigin origin)
    {
        if (origin.Kind == ValueOriginKind.Allocation)
        {
            // Sıfır uzunluklu tampon anahtar olarak kullanılamaz: bu, atanmayı
            // bekleyen bir yer tutucudur, koda gömülü bir anahtar değil.
            return IsEmptyPlaceholder(context, origin.Node) ? null : SecretKind.PredictableZero;
        }

        if (origin.Node is not ExpressionSyntax expression || IsEmptyPlaceholder(context, expression))
        {
            return null;
        }

        var scan = new AssemblyScan();
        if (!IsEmbeddedValue(context, resolver, expression, 0, scan))
        {
            return null;
        }

        return scan.UsesPublicParts ? SecretKind.PublicParts : SecretKind.Literal;
    }

    /// <summary>Birleştirme çözülürken toplanan bilgi: herkesçe bilinebilen parça kullanıldı mı?</summary>
    private sealed class AssemblyScan
    {
        public bool UsesPublicParts { get; set; }
    }

    /// <summary>İfade sabit bir değer mi, yoksa tamamı sabit parçalardan mı kurulmuş?</summary>
    private static bool IsEmbeddedValue(
        RuleContext context,
        ValueOriginResolver resolver,
        ExpressionSyntax expression,
        int depth,
        AssemblyScan scan)
    {
        var constant = context.SemanticModel.GetConstantValue(expression, context.CancellationToken);
        if (constant is { HasValue: true, Value: string or char })
        {
            return true;
        }

        if (expression.IsKind(SyntaxKind.Utf8StringLiteralExpression)
            || IsConstantValueCollection(context, expression))
        {
            return true;
        }

        // Makine/kullanıcı adı, tarih/saat: kaynak kodda yazılı değil ama herkesçe
        // bilinebilir ya da tahmin edilebilir (T-007, açık 3).
        if (IsPubliclyKnowable(context, expression))
        {
            scan.UsesPublicParts = true;
            return true;
        }

        return depth < MaxAssemblyDepth
            && IsAssembledFromEmbeddedParts(context, resolver, expression, depth, scan);
    }

    /// <summary>
    /// Anahtar parçalardan kuruluyorsa (<c>Prefix + Suffix</c>, <c>string.Concat(a, b)</c>,
    /// <c>$"{A}{B}"</c>, <c>a.Concat(b)</c>) ve parçaların hepsi koda gömülü ise, anahtar
    /// da gömülüdür. Bulgu, parçaların tanımlandığı satırlara değil anahtarın kurulduğu
    /// satıra konur: sorunun kaynağı o satırdaki birleştirmedir.
    /// </summary>
    private static bool IsAssembledFromEmbeddedParts(
        RuleContext context,
        ValueOriginResolver resolver,
        ExpressionSyntax expression,
        int depth,
        AssemblyScan scan)
    {
        var parts = AssemblyParts(context, expression);
        if (parts.IsDefaultOrEmpty)
        {
            return false;
        }

        // $"anahtar-{sayac}" gibi interpolasyonlarda sabit metnin kendisi gömülü parçadır.
        var embeddedParts = expression is InterpolatedStringExpressionSyntax interpolated
            && interpolated.Contents.OfType<InterpolatedStringTextSyntax>()
                .Any(text => text.TextToken.ValueText.Length > 0)
            ? 1
            : 0;

        foreach (var part in parts)
        {
            // Sayı/bool/enum parçalar anahtara entropi katmaz: değişken olmaları
            // anahtarı tahmin edilemez yapmaz.
            if (IsLowEntropyPart(context, part))
            {
                continue;
            }

            if (IsPubliclyKnowable(context, part))
            {
                scan.UsesPublicParts = true;
                embeddedParts++;
                continue;
            }

            var origins = resolver.Resolve(part);
            if (origins.IsEmpty)
            {
                return false;
            }

            foreach (var origin in origins)
            {
                if (origin.Kind != ValueOriginKind.Expression
                    || origin.Node is not ExpressionSyntax partExpression
                    || !IsEmbeddedValue(context, resolver, partExpression, depth + 1, scan))
                {
                    return false;
                }
            }

            embeddedParts++;
        }

        // En az bir parça gerçekten koda gömülü olmalı: yalnızca sayılardan kurulan
        // bir değer "gömülü anahtar" değil, başka bir sorundur.
        return embeddedParts > 0;
    }

    /// <summary>
    /// Herkesçe bilinebilen ya da tahmin edilebilen çerçeve değerleri: <c>Environment.MachineName</c>,
    /// <c>UserName</c>, <c>UserDomainName</c>, <c>OSVersion</c>; <c>DateTime/DateTimeOffset.Now/UtcNow/Today</c>.
    /// Bunların biçimlendirmeleri (<c>.ToString("yyyyMM")</c>) ve üyeleri (<c>.Year</c>) de aynı.
    /// Parametreden, yapılandırmadan ya da rastgele üreticiden gelen değerler bu kümede değil:
    /// onlar bilinmeyen sayılır ve bulgu üretmez.
    /// </summary>
    private static bool IsPubliclyKnowable(RuleContext context, ExpressionSyntax expression)
    {
        var current = ExpressionContext.Unwrap(expression);
        for (var step = 0; step < 4; step++)
        {
            if (context.SemanticModel.GetSymbolInfo(current, context.CancellationToken).Symbol is IPropertySymbol property
                && CryptoTypeTable.IsFrameworkSymbol(property)
                && property.ContainingType.ContainingNamespace?.ToDisplayString() == "System"
                && property.IsStatic
                && (property.ContainingType.Name, property.Name) is
                    ("Environment", "MachineName" or "UserName" or "UserDomainName" or "OSVersion")
                    or ("DateTime" or "DateTimeOffset", "Now" or "UtcNow" or "Today"))
            {
                return true;
            }

            switch (current)
            {
                // DateTime.UtcNow.ToString("yyyyMM"), Environment.MachineName.ToUpperInvariant()
                case InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax access }
                    when access.Name.Identifier.ValueText is "ToString" or "ToUpperInvariant" or "ToLowerInvariant"
                        or "ToUpper" or "ToLower" or "Trim":
                    current = ExpressionContext.Unwrap(access.Expression);
                    continue;

                // DateTime.UtcNow.Date, DateTime.Today.Month
                case MemberAccessExpressionSyntax member
                    when context.SemanticModel.GetSymbolInfo(member, context.CancellationToken).Symbol
                        is IPropertySymbol { IsStatic: false }:
                    current = ExpressionContext.Unwrap(member.Expression);
                    continue;

                default:
                    return false;
            }
        }

        return false;
    }

    /// <summary>Birleştirme ifadesinin parçaları; birleştirme değilse boş.</summary>
    private static ImmutableArray<ExpressionSyntax> AssemblyParts(
        RuleContext context,
        ExpressionSyntax expression)
    {
        switch (expression)
        {
            case BinaryExpressionSyntax binary when binary.IsKind(SyntaxKind.AddExpression):
                return ImmutableArray.Create(binary.Left, binary.Right);

            case InterpolatedStringExpressionSyntax interpolated:
            {
                var holes = interpolated.Contents
                    .OfType<InterpolationSyntax>()
                    .Select(interpolation => interpolation.Expression)
                    .ToImmutableArray();

                // Deliği olmayan interpolasyon zaten sabittir (yukarıda yakalanır).
                return holes;
            }

            case InvocationExpressionSyntax invocation:
            {
                if (context.SemanticModel.GetSymbolInfo(invocation, context.CancellationToken).Symbol
                    is not IMethodSymbol { Name: "Concat" or "Join" or "Format" } method
                    || !CryptoTypeTable.IsFrameworkSymbol(method))
                {
                    return ImmutableArray<ExpressionSyntax>.Empty;
                }

                var builder = ImmutableArray.CreateBuilder<ExpressionSyntax>();

                // Statik çağrılarda (string.Format, string.Concat) "alıcı" bir değer
                // değil tip adıdır; yalnızca gerçek bir değer olduğunda parça sayılır.
                if (ExpressionContext.SplitInvocation(invocation).Receiver is { } receiver
                    && context.SemanticModel.GetSymbolInfo(receiver, context.CancellationToken).Symbol
                        is not ITypeSymbol
                    && KeyMaterial.CanCarrySecretValue(
                        context.SemanticModel.GetTypeInfo(receiver, context.CancellationToken).Type))
                {
                    builder.Add(receiver);
                }

                foreach (var argument in invocation.ArgumentList.Arguments)
                {
                    var type = context.SemanticModel
                        .GetTypeInfo(argument.Expression, context.CancellationToken).Type;

                    if (KeyMaterial.CanCarrySecretValue(type))
                    {
                        builder.Add(argument.Expression);
                    }
                }

                return builder.Count > 0 ? builder.ToImmutable() : ImmutableArray<ExpressionSyntax>.Empty;
            }

            default:
                return ImmutableArray<ExpressionSyntax>.Empty;
        }
    }

    /// <summary>
    /// Boş değer: <c>string.Empty</c>, <c>Array.Empty&lt;byte&gt;()</c>, <c>[]</c>,
    /// boş metin sabiti, <c>new byte[0]</c>. Bunlar anahtar olarak kullanılamaz;
    /// C#'ta null olmayan alan/özellik başlangıç değeri olarak yaygın kullanılan
    /// yer tutuculardır. Gerçek değer sonradan atanır ve değer izleyicisi o atamayı
    /// bulur — bu yüzden boş değerin kendisi bulgu üretmez.
    /// </summary>
    private static bool IsEmptyPlaceholder(RuleContext context, SyntaxNode node)
    {
        switch (node)
        {
            case CollectionExpressionSyntax { Elements.Count: 0 }:
                return true;

            case LiteralExpressionSyntax literal:
                return literal.Token.ValueText.Length == 0;

            case MemberAccessExpressionSyntax { Name.Identifier.ValueText: "Empty" } member:
                return context.SemanticModel.GetSymbolInfo(member, context.CancellationToken).Symbol
                    is IFieldSymbol { IsStatic: true, ContainingType.SpecialType: SpecialType.System_String };

            case InvocationExpressionSyntax invocation:
                return context.SemanticModel.GetSymbolInfo(invocation, context.CancellationToken).Symbol
                    is IMethodSymbol { Name: "Empty", IsStatic: true, ContainingType.Name: "Array" or "Enumerable" };

            case ArrayCreationExpressionSyntax array:
                foreach (var rank in array.Type.RankSpecifiers)
                {
                    foreach (var size in rank.Sizes)
                    {
                        if (context.SemanticModel.GetConstantValue(size, context.CancellationToken)
                            is { HasValue: true, Value: 0 })
                        {
                            return true;
                        }
                    }
                }

                return false;

            default:
                return false;
        }
    }

    /// <summary>
    /// Parça entropi katmıyor mu? Sayı, bool, enum ve bunların <c>ToString()</c>
    /// biçimleri tahmin edilebilir değerlerdir: sabit bir parçayla birleştirilen
    /// böyle bir değer anahtarı rastgele yapmaz (<c>"key-" + counter</c>).
    /// </summary>
    private static bool IsLowEntropyPart(RuleContext context, ExpressionSyntax part)
    {
        var expression = ExpressionContext.Unwrap(part);

        // counter.ToString(), id.ToString("D4") gibi biçimlendirmelerde alıcıya bakılır.
        if (expression is InvocationExpressionSyntax
            {
                Expression: MemberAccessExpressionSyntax { Name.Identifier.ValueText: "ToString" } access,
            })
        {
            expression = ExpressionContext.Unwrap(access.Expression);
        }

        var type = context.SemanticModel.GetTypeInfo(expression, context.CancellationToken).Type;

        if (type is null)
        {
            return false;
        }

        if (type.TypeKind == TypeKind.Enum)
        {
            return true;
        }

        return type.SpecialType is SpecialType.System_Boolean
            or SpecialType.System_Char
            or SpecialType.System_Byte
            or SpecialType.System_SByte
            or SpecialType.System_Int16
            or SpecialType.System_UInt16
            or SpecialType.System_Int32
            or SpecialType.System_UInt32
            or SpecialType.System_Int64
            or SpecialType.System_UInt64;
    }

    /// <summary>new byte[] { 1, 2, 3 }, new[] { 1, 2 }, [1, 2, 3] — hepsi sabit değerlerden mi?</summary>
    private static bool IsConstantValueCollection(RuleContext context, ExpressionSyntax expression)
    {
        // C# 12 koleksiyon ifadesi: byte[] key = [0x01, 0x02];
        if (expression is CollectionExpressionSyntax collectionExpression)
        {
            if (collectionExpression.Elements.Count == 0)
            {
                return false;
            }

            foreach (var element in collectionExpression.Elements)
            {
                if (element is not ExpressionElementSyntax { Expression: { } value }
                    || !context.SemanticModel.GetConstantValue(value, context.CancellationToken).HasValue)
                {
                    return false;
                }
            }

            return true;
        }

        var elements = expression switch
        {
            ArrayCreationExpressionSyntax { Initializer: { } initializer } => initializer.Expressions,
            ImplicitArrayCreationExpressionSyntax implicitArray => implicitArray.Initializer.Expressions,
            StackAllocArrayCreationExpressionSyntax { Initializer: { } stackInitializer }
                => stackInitializer.Expressions,
            InitializerExpressionSyntax initializer => initializer.Expressions,
            _ => default,
        };

        if (elements.Count == 0)
        {
            return false;
        }

        foreach (var element in elements)
        {
            if (!context.SemanticModel.GetConstantValue(element, context.CancellationToken).HasValue)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Bildirim taramasında ek süzgeç: sır gibi görünmeyen metinler (adres, boşluk
    /// içeren açıklama, çok kısa değer) bildirilmez. Hedefe bağlı bulgularda bu süzgeç
    /// uygulanmaz; orada değerin anahtar olarak kullanıldığı zaten belli.
    /// </summary>
    private static bool IsConvincingSecret(RuleContext context, ValueOrigin origin, SecretKind kind)
    {
        if (kind != SecretKind.Literal || origin.Node is not ExpressionSyntax expression)
        {
            return true;
        }

        var constant = context.SemanticModel.GetConstantValue(expression, context.CancellationToken);
        if (constant is not { HasValue: true, Value: string text })
        {
            return true;
        }

        return text.Length >= 4
            && !text.Contains("://", StringComparison.Ordinal)
            && !text.Any(char.IsWhiteSpace);
    }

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

    /// <summary>
    /// Bulgu bildirim yolundan mı geldi (adı sır belirten sabit; bkz. 2. yol)? Hedefe bağlı
    /// bulgularda değerin bir kripto API'sine gittiği zaten belli. LLM doğrulaması (M4)
    /// varsayılan olarak yalnızca bildirim yolundaki bulgulara uygulanır.
    /// </summary>
    public static bool IsDeclarationFinding(Finding finding)
        => finding.RuleId == "CRY003" && finding.Message.StartsWith('"');

    /// <summary>Bulgu "tahmin edilebilir" türünde mi (boş ya da hiç doldurulmamış değer)?</summary>
    public static bool IsPredictableFinding(Finding finding)
        => finding.RuleId == "CRY003" && finding.Severity == SeverityOf(SecretKind.PredictableZero);

    private static Severity SeverityOf(SecretKind kind)
        => kind == SecretKind.Literal ? Severity.Critical : Severity.High;

    private static int LineOf(SyntaxNode node)
        => node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;

    private static string SinkMessage(SecretKind kind, string target) => kind switch
    {
        SecretKind.PredictableZero =>
            $"Anahtar malzemesi ({target}) tahmin edilebilir: değer boş ya da hiç doldurulmamış "
            + "(tümü sıfır). RandomNumberGenerator.Fill/GetBytes ile kriptografik rastgele değer üretin.",

        SecretKind.PublicParts =>
            $"Anahtar malzemesi ({target}) herkesçe bilinebilen değerlerden (makine/kullanıcı adı, tarih, sabit metin) "
            + "kuruluyor: saldırgan aynı değeri yeniden üretebilir. Anahtarı rastgele üretip güvenli bir yerde saklayın "
            + "ya da bir anahtar kasasından okuyun.",

        _ =>
            $"Anahtar malzemesi ({target}) koda gömülü. Kaynak koda erişen herkes anahtarı görür "
            + "ve anahtar döndürülemez; değeri ortam değişkeninden, yapılandırmadan ya da bir "
            + "anahtar kasasından okuyun.",
    };

    private static string DeclarationMessage(SecretKind kind, string name) => kind switch
    {
        SecretKind.PredictableZero =>
            $"\"{name}\" tahmin edilebilir bir anahtar malzemesi veriyor: değer boş ya da tümü sıfır. "
            + "RandomNumberGenerator ile üretilen değer kullanın.",

        SecretKind.PublicParts =>
            $"\"{name}\" herkesçe bilinebilen değerlerden (makine/kullanıcı adı, tarih, sabit metin) kurulan bir anahtar "
            + "malzemesi veriyor: tahmin edilebilir. Rastgele üretilmiş ve güvenli saklanan bir değer kullanın.",

        _ =>
            $"\"{name}\" koda gömülü bir sır veriyor. Kaynak kod sır saklamak için uygun değil; "
            + "değeri ortam değişkeninden, yapılandırmadan ya da bir anahtar kasasından okuyun.",
    };

    /// <summary>Dosya System.Security.Cryptography'i kullanıyor mu? (using bildirimlerinden)</summary>
    private static bool ImportsCryptography(RuleContext context)
    {
        foreach (var directive in context.Root.DescendantNodes().OfType<UsingDirectiveSyntax>())
        {
            if (directive.Name is null)
            {
                continue;
            }

            var symbol = context.SemanticModel.GetSymbolInfo(directive.Name, context.CancellationToken).Symbol;
            var name = symbol switch
            {
                INamespaceSymbol ns => ns.ToDisplayString(),
                INamedTypeSymbol type => type.ToDisplayString(),
                _ => null,
            };

            if (name is not null
                && name.StartsWith(CryptoTypeTable.CryptographyNamespace, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }
}
