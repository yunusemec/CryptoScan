using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules.Analysis;

/// <summary>
/// Bir değerin "anahtar malzemesi" olarak kullanıldığı yerler (hedefler/sink'ler):
/// <c>aes.Key</c>, <c>aes.IV</c>, <c>new HMACSHA256(key)</c>,
/// <c>aes.CreateEncryptor(rgbKey, rgbIV)</c>, <c>new Rfc2898DeriveBytes(password, salt, ...)</c>,
/// <c>ProtectedData.Protect(data, optionalEntropy, scope)</c> gibi.
///
/// Hedefler tek tek sayılmak yerine semboller üzerinden tanınır: üye/parametre
/// System.Security.Cryptography altında bir çerçeve API'sine ait olacak, tipi
/// anahtar taşıyabilecek bir tip (byte[]/string/char[]/Span&lt;byte&gt;) olacak ve
/// adı anahtar malzemesi sözcüklerinden birini içerecek. Böylece listede olmayan
/// API'ler de (yeni .NET sürümleri dahil) kendiliğinden kapsanır.
/// </summary>
public static class KeyMaterial
{
    /// <summary>Bir değerin anahtar malzemesi olarak kullanıldığı tek bir yer.</summary>
    /// <param name="Value">Hedefe giden ifade (atamanın sağ tarafı ya da argüman).</param>
    /// <param name="Target">Hedefin adı: "Key", "IV", "salt", "password"...</param>
    /// <param name="Algorithm">Hedefi barındıran kriptografi tipinin okunabilir adı.</param>
    /// <param name="SinkNode">Hedefin bulunduğu düğüm (atama ya da çağrı).</param>
    public sealed record Sink(ExpressionSyntax Value, string Target, string? Algorithm, SyntaxNode SinkNode);

    /// <summary>Dosyadaki bütün anahtar malzemesi hedeflerini toplar.</summary>
    public static ImmutableArray<Sink> Collect(RuleContext context)
    {
        var sinks = ImmutableArray.CreateBuilder<Sink>();

        foreach (var node in context.Root.DescendantNodes())
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            switch (node)
            {
                // aes.Key = ... / new Aes... { Key = ... }
                case AssignmentExpressionSyntax assignment
                    when assignment.IsKind(Microsoft.CodeAnalysis.CSharp.SyntaxKind.SimpleAssignmentExpression):
                {
                    var target = context.SemanticModel
                        .GetSymbolInfo(assignment.Left, context.CancellationToken).Symbol;

                    if (IsCryptoKeyMember(target))
                    {
                        var receiver = (assignment.Left as MemberAccessExpressionSyntax)?.Expression;

                        sinks.Add(new Sink(
                            assignment.Right,
                            target!.Name,
                            ReceiverAlgorithm(context, receiver) ?? AlgorithmOf(target.ContainingType),
                            assignment));
                    }

                    break;
                }

                case InvocationExpressionSyntax invocation:
                    CollectArguments(context, invocation, invocation.ArgumentList, sinks);
                    break;

                case ObjectCreationExpressionSyntax creation:
                    CollectArguments(context, creation, creation.ArgumentList, sinks);
                    break;

                case ImplicitObjectCreationExpressionSyntax implicitCreation:
                    CollectArguments(context, implicitCreation, implicitCreation.ArgumentList, sinks);
                    break;
            }
        }

        return sinks.ToImmutable();
    }

    /// <summary>Üye (özellik/alan), bir kripto API'sinde anahtar malzemesi mi? (aes.Key, hmac.Key)</summary>
    public static bool IsCryptoKeyMember(ISymbol? symbol)
    {
        if (symbol is not (IPropertySymbol or IFieldSymbol))
        {
            return false;
        }

        var type = symbol switch
        {
            IPropertySymbol property => property.Type,
            IFieldSymbol field => field.Type,
            _ => null,
        };

        return IsKeyMaterialName(symbol.Name)
            && IsSecretCarryingType(type)
            && CryptoTypeTable.IsFrameworkSymbol(symbol)
            && CryptoTypeTable.IsInCryptographyNamespace(symbol);
    }

    /// <summary>
    /// Parametrenin tipi, bildiriminde bir tip parametresi mi? (<c>Dictionary&lt;TKey,
    /// TValue&gt;.Add(TKey key, ...)</c>, <c>OrderBy(Func&lt;T, TKey&gt; keySelector)</c>)
    /// Buradaki "key" sözlük/sıralama anahtarıdır: kriptografik anahtar parametreleri
    /// her zaman somut tiptedir (byte[], string, Span&lt;byte&gt;).
    /// </summary>
    public static bool IsGenericCollectionParameter(IParameterSymbol parameter)
        => parameter.OriginalDefinition.Type.TypeKind == TypeKind.TypeParameter;

    /// <summary>Parametre, bir kripto API'sinde anahtar malzemesi mi? (key, rgbIV, salt, password)</summary>
    public static bool IsCryptoKeyParameter(IParameterSymbol parameter)
    {
        var owner = parameter.ContainingSymbol;

        return !IsGenericCollectionParameter(parameter)
            && IsKeyMaterialName(parameter.Name)
            && IsSecretCarryingType(parameter.Type)
            && owner is not null
            && CryptoTypeTable.IsFrameworkSymbol(owner)
            && CryptoTypeTable.IsInCryptographyNamespace(owner);
    }

    /// <summary>
    /// Ad anahtar malzemesi gösteriyor mu? Ölçü/kimlik sözcükleri (KeySize, keyName,
    /// tokenCount) anahtarın kendisi değil onunla ilgili bir sayı/etiket olduğu için,
    /// kriptografi dışı nitelemeler (answerKey, cacheKey, primaryKey) ise farklı bir
    /// "anahtar" anlamı taşıdığı için ayıklanır.
    /// </summary>
    public static bool IsKeyMaterialName(string name)
        => NameSegments.HeadMatches(name, NameSegments.KeyMaterial) && !IsExcludedName(name);

    /// <summary>Ad, güvenlik amacıyla üretilmiş bir değer gösteriyor mu? (token, otp, parola)</summary>
    public static bool IsSecurityValueName(string name)
        => NameSegments.HeadMatches(name, NameSegments.SecurityPurpose) && !IsExcludedName(name);

    /// <summary>Ad, koda gömülü sır olarak bildirilmiş bir değer gösteriyor mu?</summary>
    public static bool IsEmbeddedSecretName(string name)
        => NameSegments.HeadMatches(name, NameSegments.EmbeddedSecret) && !IsExcludedName(name);

    /// <summary>
    /// <paramref name="name"/> adlı bir güvenlik değeri bu tipte tutulabilir mi?
    /// Anahtar/IV/salt yalnızca metin ya da bayt dizisi olarak anlamlıdır; tek
    /// kullanımlık kod, PIN ve sayısal token ise tam sayı olabilir. Böylece
    /// sıralama için kullanılan <c>int key</c> güvenlik hedefi sayılmaz.
    /// Koleksiyonlar, nesneler ve bool hiçbir durumda hedef değildir.
    /// </summary>
    public static bool IsSecurityValueType(ITypeSymbol? type, string name)
    {
        if (type is null)
        {
            return false;
        }

        // Task<string>/ValueTask<byte[]>: asenkron bir metot da değeri üretir.
        if (type is INamedTypeSymbol { IsGenericType: true, TypeArguments.Length: 1 } awaitable
            && awaitable.Name is "Task" or "ValueTask"
            && awaitable.ContainingNamespace?.ToDisplayString() == "System.Threading.Tasks")
        {
            type = awaitable.TypeArguments[0];
        }

        if (IsSecretCarryingType(type))
        {
            return true;
        }

        if (!NameSegments.Matches(name, NameSegments.NumericSecurityValue))
        {
            return false;
        }

        if (type.SpecialType is SpecialType.System_Int32
            or SpecialType.System_Int64
            or SpecialType.System_UInt32
            or SpecialType.System_UInt64
            or SpecialType.System_Int16
            or SpecialType.System_UInt16)
        {
            return true;
        }

        return type.Name == "Guid" && type.ContainingNamespace?.ToDisplayString() == "System";
    }

    private static bool IsExcludedName(string name)
        => NameSegments.Matches(name, NameSegments.Measurement)
           || NameSegments.Matches(name, NameSegments.NonSecurityQualifier);

    /// <summary>Tip bir sır/anahtar taşıyabilir mi? (byte[], string, char[], Span&lt;byte&gt;)</summary>
    public static bool IsSecretCarryingType(ITypeSymbol? type)
    {
        if (type is null)
        {
            return false;
        }

        if (type.SpecialType is SpecialType.System_String or SpecialType.System_Char)
        {
            return true;
        }

        if (type is IArrayTypeSymbol array)
        {
            return array.ElementType.SpecialType is SpecialType.System_Byte or SpecialType.System_Char;
        }

        return IsByteSpanLike(type);
    }

    /// <summary>
    /// Sır değerini taşıyabilen her tip: sır taşıyan tiplerin yanında bayt/karakter
    /// dizileri (<c>IEnumerable&lt;byte&gt;</c>, <c>List&lt;char&gt;</c>). LINQ zincirleriyle
    /// kurulan anahtarları izleyebilmek için gerekiyor.
    /// </summary>
    public static bool CanCarrySecretValue(ITypeSymbol? type)
    {
        if (IsSecretCarryingType(type))
        {
            return true;
        }

        if (type is null)
        {
            return false;
        }

        // StringBuilder: parça parça kurulan metin de sır taşıyabilir.
        if (type is { Name: "StringBuilder" } builder
            && builder.ContainingNamespace?.ToDisplayString() == "System.Text")
        {
            return true;
        }

        foreach (var candidate in type.AllInterfaces.Append(type as INamedTypeSymbol))
        {
            if (candidate is { IsGenericType: true, Name: "IEnumerable" }
                && candidate.ContainingNamespace?.ToDisplayString() == "System.Collections.Generic"
                && candidate.TypeArguments.Length == 1
                && candidate.TypeArguments[0].SpecialType
                    is SpecialType.System_Byte or SpecialType.System_Char)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>İçeriği çağrılan metot tarafından doldurulabilecek bir tampon mu?</summary>
    public static bool IsMutableBufferType(ITypeSymbol? type)
    {
        if (type is IArrayTypeSymbol)
        {
            return true;
        }

        // Buffer.BlockCopy(Array src, ..., Array dst, ...) ve Array.Copy parametreleri
        // somut dizi tipinde değil, System.Array tipindedir.
        if (type?.SpecialType == SpecialType.System_Array)
        {
            return true;
        }

        return type is INamedTypeSymbol { IsGenericType: true } named
            && named.Name is "Span" or "Memory"
            && named.ContainingNamespace?.ToDisplayString() == "System";
    }

    /// <summary>Hedefi barındıran kriptografi tipinin bulguda görünecek adı.</summary>
    private static string? AlgorithmOf(INamedTypeSymbol? containingType)
        => containingType is null ? null : SymbolHelpers.FriendlyAlgorithmName(containingType);

    /// <summary>
    /// Üzerinde çağrı/atama yapılan nesnenin somut tipi: <c>aes.Key = ...</c> için
    /// "AES". Üye taban sınıfta tanımlı olsa bile (SymmetricAlgorithm.Key) bulguda
    /// kullanılan gerçek algoritma görünsün diye.
    /// </summary>
    private static string? ReceiverAlgorithm(RuleContext context, ExpressionSyntax? receiver)
    {
        if (receiver is null)
        {
            return null;
        }

        var type = context.SemanticModel.GetTypeInfo(receiver, context.CancellationToken).Type;
        return type is INamedTypeSymbol named && CryptoTypeTable.IsInCryptographyNamespace(named)
            ? SymbolHelpers.FriendlyAlgorithmName(named)
            : null;
    }

    private static bool IsByteSpanLike(ITypeSymbol type)
        => type is INamedTypeSymbol { IsGenericType: true } named
           && named.Name is "Span" or "ReadOnlySpan" or "Memory" or "ReadOnlyMemory"
           && named.ContainingNamespace?.ToDisplayString() == "System"
           && named.TypeArguments.Length == 1
           && named.TypeArguments[0].SpecialType is SpecialType.System_Byte or SpecialType.System_Char;

    private static void CollectArguments(
        RuleContext context,
        SyntaxNode sinkNode,
        BaseArgumentListSyntax? argumentList,
        ImmutableArray<Sink>.Builder sinks)
    {
        if (argumentList is null || argumentList.Arguments.Count == 0)
        {
            return;
        }

        if (context.SemanticModel.GetSymbolInfo(sinkNode, context.CancellationToken).Symbol
            is not IMethodSymbol method)
        {
            return;
        }

        var receiver = sinkNode is InvocationExpressionSyntax invocation
            ? ExpressionContext.SplitInvocation(invocation).Receiver
            : null;

        foreach (var argument in argumentList.Arguments)
        {
            if (ArgumentBinding.Parameter(method, argument) is { } parameter
                && IsCryptoKeyParameter(parameter))
            {
                sinks.Add(new Sink(
                    argument.Expression,
                    parameter.Name,
                    ReceiverAlgorithm(context, receiver) ?? AlgorithmOf(method.ContainingType),
                    sinkNode));
            }
        }
    }
}
