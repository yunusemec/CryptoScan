using Microsoft.CodeAnalysis;

namespace CryptoScan.Core.Rules;

/// <summary>Kurallarda tekrar eden sembol sorguları.</summary>
public static class SymbolHelpers
{
    /// <summary>
    /// <paramref name="type"/>, <paramref name="baseType"/> ile aynı mı yoksa ondan
    /// türüyor mu? (Taban tipli alanlar/parametreler üzerinden yapılan çağrılar için gerekli.)
    /// </summary>
    public static bool InheritsFrom(ITypeSymbol? type, ITypeSymbol? baseType)
    {
        if (type is null || baseType is null)
        {
            return false;
        }

        for (var current = type; current is not null; current = current.BaseType)
        {
            if (SymbolEqualityComparer.Default.Equals(current, baseType))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Kriptografi tipinin okunabilir adı: "AesManaged" → "AES",
    /// "TripleDESCryptoServiceProvider" → "TripleDES".
    /// </summary>
    public static string FriendlyAlgorithmName(ITypeSymbol type)
    {
        var name = type.Name;

        foreach (var suffix in new[] { "CryptoServiceProvider", "ServiceProvider", "Managed", "Cng", "Csp" })
        {
            if (name.Length > suffix.Length && name.EndsWith(suffix, StringComparison.Ordinal))
            {
                name = name[..^suffix.Length];
                break;
            }
        }

        return name switch
        {
            "Aes" => "AES",
            "Des" => "DES",
            "TripleDes" => "TripleDES",
            "Rc2" => "RC2",
            _ => name,
        };
    }
}
