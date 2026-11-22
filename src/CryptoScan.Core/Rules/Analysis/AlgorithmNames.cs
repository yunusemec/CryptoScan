using System.Collections.Immutable;
using Microsoft.CodeAnalysis;

namespace CryptoScan.Core.Rules.Analysis;

/// <summary>
/// .NET kriptografi API'lerinde algoritma adıyla seçim (<c>CryptoConfig.CreateFromName("MD5")</c>,
/// <c>HashAlgorithm.Create("SHA1")</c>, <c>new HashAlgorithmName("MD5")</c>) için yardımcılar.
///
/// Burada karşılaştırılan şey kaynak metni değil, semantic model'in çözümlediği
/// <em>sabit değerdir</em>: <c>const string Alg = "MD5"; HashAlgorithm.Create(Alg)</c>
/// da yakalanır. Ayrıca argümanın gerçekten bir algoritma-adı parametresine gittiği
/// doğrulanır; böylece "MD5" metni bir parola ya da günlük mesajı olduğunda bulgu üretilmez.
/// </summary>
public static class AlgorithmNames
{
    /// <summary>
    /// BCL'de algoritmayı adıyla seçen parametrelerin adları. Parametre adı sembolden
    /// gelir, kaynak metninden değil.
    /// </summary>
    private static readonly ImmutableHashSet<string> SelectorParameterNames = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "name",
        "algName",
        "algorithm",
        "algorithmName",
        "hashName",
        "hashAlgorithm",
        "hashAlgorithmName",
        "halg",
        "strName",
        "friendlyName",
        "rngName");

    /// <summary>
    /// Adı karşılaştırmaya hazırlar: ad alanı öneki atılır, büyük harfe çevrilir,
    /// ayırıcılar silinir. "System.Security.Cryptography.MD5" → "MD5", "SHA-1" → "SHA1".
    /// </summary>
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var trimmed = value.Trim();
        var lastDot = trimmed.LastIndexOf('.');

        // Nitelikli ad ("System.Security.Cryptography.MD5") ise son parçayı al.
        // OID'ler (1.3.14.3.2.26) de buraya düşer ama son parçası ad kümelerinde yok.
        if (lastDot >= 0 && lastDot < trimmed.Length - 1)
        {
            trimmed = trimmed[(lastDot + 1)..];
        }

        var builder = new System.Text.StringBuilder(trimmed.Length);
        foreach (var character in trimmed)
        {
            if (character is '-' or '_' or ' ' or '/')
            {
                continue;
            }

            builder.Append(char.ToUpperInvariant(character));
        }

        return builder.Length == 0 ? null : builder.ToString();
    }

    /// <summary>
    /// Parametre, bir kriptografi API'sinde algoritmayı adıyla seçen parametre mi?
    /// (Çerçeve sembolü + System.Security.Cryptography ad alanı + string/object tipi
    /// + bilinen parametre adı.)
    /// </summary>
    public static bool IsAlgorithmSelector(IParameterSymbol parameter)
    {
        if (parameter.Type.SpecialType is not (SpecialType.System_String or SpecialType.System_Object))
        {
            return false;
        }

        if (!SelectorParameterNames.Contains(parameter.Name))
        {
            return false;
        }

        var owner = parameter.ContainingSymbol;
        return owner is not null
            && CryptoTypeTable.IsFrameworkSymbol(owner)
            && CryptoTypeTable.IsInCryptographyNamespace(owner);
    }
}
