using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using Microsoft.CodeAnalysis;

namespace CryptoScan.Core.Rules.Analysis;

/// <summary>
/// Derleme başına bir kez çözümlenen kriptografi tipleri. Kurallar tip adlarını
/// metin olarak karşılaştırmak yerine buradan gerçek sembolleri alır; böylece
/// <c>using X = ...</c> alias'ları ve türetilmiş sınıflar da doğru çözümlenir.
/// </summary>
public sealed class CryptoTypeTable
{
    public const string CryptographyNamespace = "System.Security.Cryptography";

    private static readonly ConditionalWeakTable<Compilation, CryptoTypeTable> Cache = new();

    private readonly Compilation _compilation;
    private readonly Dictionary<string, INamedTypeSymbol?> _resolved = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    private CryptoTypeTable(Compilation compilation) => _compilation = compilation;

    public static CryptoTypeTable For(Compilation compilation)
        => Cache.GetValue(compilation, static key => new CryptoTypeTable(key));

    /// <summary>Tam metadata adıyla tip çözümler; bulunamazsa null.</summary>
    public INamedTypeSymbol? Type(string metadataName)
    {
        lock (_gate)
        {
            if (_resolved.TryGetValue(metadataName, out var cached))
            {
                return cached;
            }

            var symbol = _compilation.GetTypeByMetadataName(metadataName);
            _resolved[metadataName] = symbol;
            return symbol;
        }
    }

    /// <summary>System.Security.Cryptography altındaki tipi kısa adıyla çözümler.</summary>
    public INamedTypeSymbol? Crypto(string simpleName) => Type($"{CryptographyNamespace}.{simpleName}");

    /// <summary>Kısa adların çözümlenebilenlerini döndürür (eksik tipler sessizce atlanır).</summary>
    public ImmutableArray<INamedTypeSymbol> CryptoTypes(IEnumerable<string> simpleNames)
    {
        var builder = ImmutableArray.CreateBuilder<INamedTypeSymbol>();

        foreach (var name in simpleNames)
        {
            if (Crypto(name) is { } symbol)
            {
                builder.Add(symbol);
            }
        }

        return builder.ToImmutable();
    }

    /// <summary>Sembol taranan kaynaklarda değil, bir referans assembly'de mi tanımlı?</summary>
    public static bool IsFrameworkSymbol(ISymbol symbol) => symbol.DeclaringSyntaxReferences.IsEmpty;

    /// <summary>Tip System.Security.Cryptography (ya da alt ad alanında) mı?</summary>
    public static bool IsInCryptographyNamespace(ISymbol? symbol)
    {
        var containing = symbol switch
        {
            INamedTypeSymbol type => type.ContainingNamespace,
            null => null,
            _ => symbol.ContainingType?.ContainingNamespace ?? symbol.ContainingNamespace,
        };

        var name = containing?.ToDisplayString();
        return name is not null
            && (name == CryptographyNamespace || name.StartsWith(CryptographyNamespace + ".", StringComparison.Ordinal));
    }

    /// <summary>
    /// <paramref name="type"/> taban zincirinde verilen ailelerden biri var mı?
    /// Varsa eşleşen aile sembolü döner: <c>MD5CryptoServiceProvider</c> → <c>MD5</c>.
    /// </summary>
    public static INamedTypeSymbol? MatchFamily(ITypeSymbol? type, ImmutableArray<INamedTypeSymbol> families)
    {
        if (type is null || families.IsDefaultOrEmpty)
        {
            return null;
        }

        for (var current = type; current is not null; current = current.BaseType)
        {
            foreach (var family in families)
            {
                if (SymbolEqualityComparer.Default.Equals(current, family))
                {
                    return family;
                }
            }
        }

        return null;
    }
}
