using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules;

/// <summary>
/// CRY003 — Koda gömülü anahtar/IV.
///
/// Çalışma biçimi: önce anahtar malzemesinin <em>kullanıldığı</em> yerler bulunur
/// (<see cref="KeyMaterial"/>: <c>aes.Key</c>, <c>aes.IV</c>, <c>new HMACSHA256(key)</c>,
/// <c>new Rfc2898DeriveBytes(password, salt, ...)</c>, <c>CreateEncryptor(rgbKey, rgbIV)</c>),
/// sonra oraya giden değer <see cref="ValueOriginResolver"/> ile geriye doğru izlenir.
/// Bulgu, değerin kullanıldığı satıra değil <em>tanımlandığı</em> satıra konur —
/// CLAUDE.md'deki konum sözleşmesi bu.
///
/// Gömülü sayılan değerler:
///   - sabit string/char değeri (const üzerinden gelen ad dahil, semantic model çözer),
///   - değer listesi olan dizi (<c>new byte[] { 0x01, ... }</c>, <c>[1, 2, 3]</c>),
///   - sabit string'den türetilenler (<c>Encoding.UTF8.GetBytes("...")</c>,
///     <c>Convert.FromBase64String("...")</c>, <c>"..."u8</c>),
///   - hiç doldurulmayan tampon (<c>new byte[16]</c>): tahmin edilebilir, tümü sıfır IV.
///
/// Gömülü <em>sayılmayanlar</em>: parametreyle/ortamdan/yapılandırmadan gelen değerler,
/// dosyadan okunanlar ve <c>RandomNumberGenerator</c> ile üretilenler.
///
/// Ayrıca kriptografi yapan dosyalardaki <c>const</c>/<c>static readonly</c> sır
/// bildirimleri, hedefe hiç bağlanmasalar da bildirilir.
/// </summary>
public sealed class HardcodedSecretRule : ICryptoRule
{
    /// <summary>Gömülü değerin niteliği.</summary>
    private enum SecretKind
    {
        /// <summary>Değer kaynak kodda sabit yazılmış.</summary>
        Literal,

        /// <summary>Tampon hiç doldurulmamış: tümü sıfır, tahmin edilebilir.</summary>
        PredictableZero,
    }

    public string RuleId => "CRY003";

    public string Title => "Koda gömülü anahtar/IV";

    public Severity DefaultSeverity => Severity.Critical;

    public void Analyze(RuleContext context)
    {
        var sinks = KeyMaterial.Collect(context);
        var resolver = new ValueOriginResolver(context);

        foreach (var sink in sinks)
        {
            foreach (var origin in resolver.Resolve(sink.Value, sink.SinkNode))
            {
                if (Classify(context, origin) is not { } kind)
                {
                    continue;
                }

                var sinkLine = LineOf(sink.SinkNode);
                var originLine = LineOf(origin.Node);

                context.ReportOnce(
                    origin.Node,
                    SinkMessage(kind, sink.Target),
                    sink.Algorithm,
                    kind == SecretKind.PredictableZero ? Severity.High : DefaultSeverity,
                    originLine == sinkLine ? null : new[] { sinkLine });
            }
        }

        // Kriptografi yapmayan dosyalarda "key"/"token" adlı sabitler genellikle
        // ad/başlık/uç nokta olur; bağımsız sır taraması bu yüzden yalnızca
        // kriptografiye dokunan dosyalarda çalışır.
        if (sinks.Length > 0 || ImportsCryptography(context))
        {
            ReportDeclaredSecrets(context, resolver);
        }
    }

    /// <summary>const / static readonly olarak bildirilmiş sır değerleri.</summary>
    private void ReportDeclaredSecrets(RuleContext context, ValueOriginResolver resolver)
    {
        foreach (var field in context.Root.DescendantNodes().OfType<FieldDeclarationSyntax>())
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            var isConst = field.Modifiers.Any(SyntaxKind.ConstKeyword);
            var isStaticReadOnly = field.Modifiers.Any(SyntaxKind.StaticKeyword)
                && field.Modifiers.Any(SyntaxKind.ReadOnlyKeyword);

            if (!isConst && !isStaticReadOnly)
            {
                continue;
            }

            foreach (var declarator in field.Declaration.Variables)
            {
                var name = declarator.Identifier.ValueText;

                if (!NameSegments.Matches(name, NameSegments.EmbeddedSecret)
                    || NameSegments.Matches(name, NameSegments.Measurement))
                {
                    continue;
                }

                if (context.SemanticModel.GetDeclaredSymbol(declarator, context.CancellationToken)
                        is not IFieldSymbol symbol
                    || !KeyMaterial.IsSecretCarryingType(symbol.Type))
                {
                    continue;
                }

                foreach (var origin in resolver.ResolveSymbol(symbol))
                {
                    if (Classify(context, origin) is not { } kind
                        || !IsConvincingSecret(context, origin, kind))
                    {
                        continue;
                    }

                    context.ReportOnce(
                        origin.Node,
                        DeclarationMessage(kind, name),
                        severity: kind == SecretKind.PredictableZero ? Severity.High : DefaultSeverity);
                }
            }
        }
    }

    /// <summary>Kaynak, koda gömülü bir değer mi?</summary>
    private static SecretKind? Classify(RuleContext context, ValueOrigin origin)
    {
        if (origin.Kind == ValueOriginKind.Allocation)
        {
            return SecretKind.PredictableZero;
        }

        if (origin.Node is not ExpressionSyntax expression)
        {
            return null;
        }

        var constant = context.SemanticModel.GetConstantValue(expression, context.CancellationToken);
        if (constant is { HasValue: true, Value: string or char })
        {
            return SecretKind.Literal;
        }

        if (expression.IsKind(SyntaxKind.Utf8StringLiteralExpression)
            || IsConstantValueCollection(context, expression))
        {
            return SecretKind.Literal;
        }

        return null;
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
    /// Bağımsız sır taramasında ek süzgeç: sır gibi görünmeyen metinler (adres,
    /// boşluk içeren açıklama, çok kısa değer) bildirilmez. Hedefe bağlı bulgularda
    /// bu süzgeç uygulanmaz; orada değerin anahtar olarak kullanıldığı zaten belli.
    /// </summary>
    private static bool IsConvincingSecret(RuleContext context, ValueOrigin origin, SecretKind kind)
    {
        if (kind == SecretKind.PredictableZero || origin.Node is not ExpressionSyntax expression)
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

    private static int LineOf(SyntaxNode node)
        => node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;

    private static string SinkMessage(SecretKind kind, string target) => kind switch
    {
        SecretKind.PredictableZero =>
            $"Anahtar malzemesi ({target}) tahmin edilebilir: tampon hiç doldurulmadığı için "
            + "tümü sıfır. RandomNumberGenerator.Fill/GetBytes ile kriptografik rastgele değer üretin.",

        _ =>
            $"Anahtar malzemesi ({target}) koda gömülü. Kaynak koda erişen herkes anahtarı görür "
            + "ve anahtar döndürülemez; değeri ortam değişkeninden, yapılandırmadan ya da bir "
            + "anahtar kasasından okuyun.",
    };

    private static string DeclarationMessage(SecretKind kind, string name) => kind switch
    {
        SecretKind.PredictableZero =>
            $"\"{name}\" sabiti tümü sıfır bir tampon: tahmin edilebilir anahtar malzemesi. "
            + "RandomNumberGenerator ile üretilen değer kullanın.",

        _ =>
            $"\"{name}\" sabiti koda gömülü bir sır. Kaynak kod sır saklamak için uygun değil; "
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
