using System.Collections.Immutable;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Kodda verilen kriptografik parametreleri okur: şifreleme modu, dolgu,
/// anahtar boyu, eliptik eğri ve anahtar türetme yineleme sayısı.
///
/// Mod ve dolgu <em>sabit değerden</em> okunur, kaynak metninden değil:
/// değerin tipi gerçekten <c>CipherMode</c>/<c>PaddingMode</c> olmalı ve enum
/// üyesinin adı sembolden gelmeli. Böylece <c>(CipherMode)2</c>,
/// <c>using Mod = ...CipherMode;</c> alias'ı ve <c>const</c> üzerinden verilen
/// değerler de doğru çözümlenir, "ECB" yazan bir metin ise çözümlenmez.
/// </summary>
internal sealed class CryptoParameterReader
{
    /// <summary>Anahtar boyunu bit cinsinden alan BCL parametre adları.</summary>
    private static readonly ImmutableHashSet<string> KeySizeParameterNames = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "keySize",
        "keySizeInBits",
        "dwKeySize",
        "bitLength");

    /// <summary>Anahtar türetmede yineleme sayısını alan parametre adları.</summary>
    private static readonly ImmutableHashSet<string> IterationParameterNames = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "iterations",
        "iterationCount");

    /// <summary>.NET <c>CipherMode</c> üyelerinin CycloneDX karşılıkları.</summary>
    private static readonly ImmutableDictionary<string, CryptoMode> CipherModes =
        new Dictionary<string, CryptoMode>(StringComparer.Ordinal)
        {
            ["CBC"] = CryptoMode.Cbc,
            ["ECB"] = CryptoMode.Ecb,
            ["OFB"] = CryptoMode.Ofb,
            ["CFB"] = CryptoMode.Cfb,
            // CTS (şifreli metin çalma) CycloneDX kümesinde yok.
            ["CTS"] = CryptoMode.Other,
        }.ToImmutableDictionary(StringComparer.Ordinal);

    /// <summary>.NET <c>PaddingMode</c> üyelerinin CycloneDX karşılıkları.</summary>
    private static readonly ImmutableDictionary<string, CryptoPadding> BlockPaddings =
        new Dictionary<string, CryptoPadding>(StringComparer.Ordinal)
        {
            ["PKCS7"] = CryptoPadding.Pkcs7,
            ["None"] = CryptoPadding.Raw,
            ["Zeros"] = CryptoPadding.Other,
            ["ANSIX923"] = CryptoPadding.Other,
            ["ISO10126"] = CryptoPadding.Other,
        }.ToImmutableDictionary(StringComparer.Ordinal);

    private readonly SemanticModelCache _models;
    private readonly ConstantValueResolver _constants;
    private readonly CancellationToken _cancellationToken;
    private readonly INamedTypeSymbol? _cipherModeType;
    private readonly INamedTypeSymbol? _paddingModeType;
    private readonly INamedTypeSymbol? _eccurveType;
    private readonly INamedTypeSymbol? _rsaEncryptionPaddingType;
    private readonly INamedTypeSymbol? _rsaSignaturePaddingType;
    private readonly INamedTypeSymbol? _hashAlgorithmNameType;

    public CryptoParameterReader(
        Compilation compilation,
        SemanticModelCache models,
        CancellationToken cancellationToken)
    {
        _models = models;
        _constants = new ConstantValueResolver(models, cancellationToken);
        _cancellationToken = cancellationToken;

        var table = CryptoTypeTable.For(compilation);
        _cipherModeType = table.Crypto("CipherMode");
        _paddingModeType = table.Crypto("PaddingMode");
        _eccurveType = table.Crypto("ECCurve");
        _rsaEncryptionPaddingType = table.Crypto("RSAEncryptionPadding");
        _rsaSignaturePaddingType = table.Crypto("RSASignaturePadding");
        _hashAlgorithmNameType = table.Crypto("HashAlgorithmName");
    }

    /// <summary>
    /// <c>CipherMode</c> değeri. Döndürülen ad enum üyesinin kendi adıdır
    /// ("ECB", "CTS"), eşleşen CycloneDX modu ilk değerdir. <c>Source</c>,
    /// değerin gerçekten yazıldığı ifadedir: <c>aes.Mode = LegacyMode;</c>
    /// satırında bu, <c>LegacyMode</c> alanının bildirimindeki
    /// <c>CipherMode.ECB</c>'dir.
    /// </summary>
    public (CryptoMode Mode, string Name, ExpressionSyntax Source)? ReadCipherMode(ExpressionSyntax expression)
    {
        if (_cipherModeType is null || !IsOfType(expression, _cipherModeType))
        {
            return null;
        }

        if (MemberNameOfConstant(expression, _cipherModeType) is not { } member)
        {
            return null;
        }

        var mode = CipherModes.TryGetValue(member.Name, out var mapped) ? mapped : CryptoMode.Other;
        return (mode, member.Name, member.Source);
    }

    /// <summary><c>PaddingMode</c> değeri.</summary>
    public (CryptoPadding Padding, string Name, ExpressionSyntax Source)? ReadBlockPadding(
        ExpressionSyntax expression)
    {
        if (_paddingModeType is null || !IsOfType(expression, _paddingModeType))
        {
            return null;
        }

        if (MemberNameOfConstant(expression, _paddingModeType) is not { } member)
        {
            return null;
        }

        var padding = BlockPaddings.TryGetValue(member.Name, out var mapped) ? mapped : CryptoPadding.Other;
        return (padding, member.Name, member.Source);
    }

    /// <summary>
    /// <c>RSAEncryptionPadding.OaepSHA256</c> / <c>RSASignaturePadding.Pss</c>
    /// gibi RSA dolgu nesneleri. Bunlar enum değil, statik özelliklerdir;
    /// dolgu biçimi özelliğin adından okunur.
    /// </summary>
    public (CryptoPadding Padding, string Name)? ReadRsaPadding(ExpressionSyntax expression)
    {
        var model = _models.For(expression.SyntaxTree);
        if (model is null)
        {
            return null;
        }

        var symbol = model.GetSymbolInfo(expression, _cancellationToken).Symbol;
        if (symbol is not (IPropertySymbol or IFieldSymbol or IMethodSymbol))
        {
            return null;
        }

        var owner = symbol.ContainingType;
        var isEncryptionPadding = _rsaEncryptionPaddingType is not null
            && SymbolEqualityComparer.Default.Equals(owner, _rsaEncryptionPaddingType);
        var isSignaturePadding = _rsaSignaturePaddingType is not null
            && SymbolEqualityComparer.Default.Equals(owner, _rsaSignaturePaddingType);

        if (!isEncryptionPadding && !isSignaturePadding)
        {
            return null;
        }

        // "OaepSHA256" → OAEP-SHA256, "Pkcs1" → PKCS1, "Pss" → PSS.
        var name = symbol.Name;

        if (name.StartsWith("Oaep", StringComparison.Ordinal))
        {
            var digest = name["Oaep".Length..];
            return (CryptoPadding.Oaep, digest.Length == 0 ? "OAEP" : $"OAEP-{digest.ToUpperInvariant()}");
        }

        return name switch
        {
            "Pkcs1" => (CryptoPadding.Pkcs1V15, "PKCS1-v1.5"),
            // PSS CycloneDX dolgu kümesinde yok; asıl ad korunuyor.
            "Pss" => (CryptoPadding.Other, "PSS"),
            "CreateOaep" => (CryptoPadding.Oaep, "OAEP"),
            _ => null,
        };
    }

    /// <summary>
    /// Çağrının/oluşturmanın argümanlarından anahtar boyu, yineleme sayısı ve
    /// eliptik eğri adını okur. Argümanlar parametre sembollerine bağlanarak
    /// eşleştirilir, konuma göre tahmin edilmez.
    /// </summary>
    public ArgumentParameters ReadArguments(IMethodSymbol method, BaseArgumentListSyntax? argumentList)
    {
        if (argumentList is null)
        {
            return default;
        }

        var result = default(ArgumentParameters);

        foreach (var argument in argumentList.Arguments)
        {
            if (ArgumentBinding.Parameter(method, argument) is not { } parameter)
            {
                continue;
            }

            if (parameter.Type.SpecialType == SpecialType.System_Int32)
            {
                if (KeySizeParameterNames.Contains(parameter.Name))
                {
                    result = result with { KeySizeBits = _constants.ResolveInt32(argument.Expression) };
                }
                else if (IterationParameterNames.Contains(parameter.Name))
                {
                    result = result with { Iterations = _constants.ResolveInt32(argument.Expression) };
                }

                continue;
            }

            if (_eccurveType is not null
                && SymbolEqualityComparer.Default.Equals(parameter.Type, _eccurveType))
            {
                result = result with { Curve = ReadCurveName(argument.Expression) };
                continue;
            }

            if (ReadRsaPadding(argument.Expression) is { } padding)
            {
                result = result with { Padding = padding.Padding, PaddingName = padding.Name };
            }
        }

        return result;
    }

    /// <summary>
    /// <c>ECCurve.NamedCurves.nistP256</c> → "nistP256",
    /// <c>ECCurve.CreateFromFriendlyName("secp384r1")</c> → "secp384r1".
    /// </summary>
    public string? ReadCurveName(ExpressionSyntax expression)
    {
        var model = _models.For(expression.SyntaxTree);
        if (model is null)
        {
            return null;
        }

        var unwrapped = ExpressionContext.Unwrap(expression);

        if (unwrapped is InvocationExpressionSyntax invocation)
        {
            foreach (var argument in invocation.ArgumentList.Arguments)
            {
                if (_constants.ResolveString(argument.Expression) is { Length: > 0 } friendlyName)
                {
                    return friendlyName;
                }
            }

            return null;
        }

        var symbol = model.GetSymbolInfo(unwrapped, _cancellationToken).Symbol;

        // ECCurve.NamedCurves altındaki statik alan/özellikler eğriyi adıyla verir.
        if (symbol is (IFieldSymbol or IPropertySymbol)
            && CryptoTypeTable.IsFrameworkSymbol(symbol)
            && CryptoTypeTable.IsInCryptographyNamespace(symbol)
            && symbol.ContainingType?.Name == "NamedCurves")
        {
            return symbol.Name;
        }

        // Yerel bir değişkene alınmış eğri: bildirimine kadar izle.
        if (symbol is ILocalSymbol or IFieldSymbol or IPropertySymbol)
        {
            foreach (var reference in symbol.DeclaringSyntaxReferences)
            {
                if (reference.GetSyntax(_cancellationToken) is VariableDeclaratorSyntax
                    {
                        Initializer.Value: { } initializer,
                    }
                    && !ReferenceEquals(initializer, unwrapped))
                {
                    return ReadCurveName(initializer);
                }
            }
        }

        return null;
    }

    /// <summary>
    /// Çağrının argümanlarından algoritma adını okur:
    /// <c>HashAlgorithm.Create("SHA256")</c>, <c>CryptoConfig.CreateFromName("AES")</c>.
    /// Ad yalnızca gerçekten bir algoritma-adı parametresine gidiyorsa döner.
    /// </summary>
    public IEnumerable<(string Name, ExpressionSyntax Node)> ReadSelectedAlgorithmNames(
        IMethodSymbol method,
        BaseArgumentListSyntax? argumentList)
    {
        if (argumentList is null)
        {
            yield break;
        }

        foreach (var argument in argumentList.Arguments)
        {
            if (ArgumentBinding.Parameter(method, argument) is not { } parameter
                || !AlgorithmNames.IsAlgorithmSelector(parameter))
            {
                continue;
            }

            if (_constants.ResolveString(argument.Expression) is { Length: > 0 } name)
            {
                yield return (name, argument.Expression);
            }
        }
    }

    /// <summary>İfade, <c>HashAlgorithmName</c> tipinde mi? (Özet ilkeli seçimi.)</summary>
    public bool IsHashAlgorithmName(ExpressionSyntax expression)
        => _hashAlgorithmNameType is not null && IsOfType(expression, _hashAlgorithmNameType);

    /// <summary>İfadenin (dönüştürülmüş) tipi verilen tip mi?</summary>
    private bool IsOfType(ExpressionSyntax expression, INamedTypeSymbol type)
    {
        var model = _models.For(expression.SyntaxTree);
        if (model is null)
        {
            return false;
        }

        var info = model.GetTypeInfo(expression, _cancellationToken);
        return SymbolEqualityComparer.Default.Equals(info.Type, type)
            || SymbolEqualityComparer.Default.Equals(info.ConvertedType, type);
    }

    /// <summary>
    /// İfadenin sabit değerine karşılık gelen enum üyesinin adı. Değer sabit
    /// olarak çözülür, sonra enum tipinin üyeleri arasında aynı sabite sahip
    /// olan bulunur; böylece <c>(CipherMode)2</c> de "ECB" olarak adlandırılır.
    /// </summary>
    private (string Name, ExpressionSyntax Source)? MemberNameOfConstant(
        ExpressionSyntax expression,
        INamedTypeSymbol enumType)
    {
        if (_constants.Resolve(expression) is not { } resolved)
        {
            return null;
        }

        foreach (var member in enumType.GetMembers())
        {
            if (member is IFieldSymbol { HasConstantValue: true } field
                && Equals(field.ConstantValue, resolved.Value))
            {
                return (field.Name, resolved.Source);
            }
        }

        return null;
    }

    /// <summary>Bir çağrının argümanlarından okunan parametreler.</summary>
    internal readonly record struct ArgumentParameters
    {
        public int? KeySizeBits { get; init; }

        public int? Iterations { get; init; }

        public string? Curve { get; init; }

        public CryptoPadding? Padding { get; init; }

        public string? PaddingName { get; init; }
    }
}
