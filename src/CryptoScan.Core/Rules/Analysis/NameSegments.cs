using System.Collections.Immutable;
using System.Text;

namespace CryptoScan.Core.Rules.Analysis;

/// <summary>
/// Sembol adlarını anlamlı parçalara ayırır ve güvenlikle ilgili sözcükleri tanır.
/// Kaynak metnini değil, semantic model'den gelen sembol adlarını (parametre,
/// özellik, yerel değişken adlarını) inceler: <c>rgbIV</c> → [rgb, IV],
/// <c>optionalEntropy</c> → [optional, Entropy].
///
/// Eşleşme tam parça üzerinden yapılır; bu yüzden <c>derive</c> içindeki "iv"
/// ya da <c>pinned</c> içindeki "pin" eşleşmez.
/// </summary>
public static class NameSegments
{
    /// <summary>Kriptografik anahtar malzemesi: Key/IV/salt/nonce/parola.</summary>
    public static readonly ImmutableHashSet<string> KeyMaterial = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "key",
        "keys",
        "iv",
        "ivs",
        "nonce",
        "salt",
        "secret",
        "password",
        "passwords",
        "passphrase",
        "pwd",
        "entropy");

    /// <summary>
    /// Güvenlik amaçlı üretilen değerler: anahtar malzemesinin yanında token,
    /// tek kullanımlık kod ve kimlik bilgileri.
    /// </summary>
    public static readonly ImmutableHashSet<string> SecurityPurpose = KeyMaterial
        .Union(new[] { "token", "tokens", "otp", "credential", "credentials", "apikey" });

    /// <summary>
    /// Anahtarın kendisini değil, onunla ilgili bir sayı/etiket/konumu gösteren
    /// sözcükler: <c>KeySize</c>, <c>keyName</c>, <c>tokenCount</c>, <c>saltIndex</c>.
    /// Bu sözcüklerden biri varsa ad anahtar malzemesi sayılmaz.
    /// </summary>
    public static readonly ImmutableHashSet<string> Measurement = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "size",
        "length",
        "len",
        "count",
        "index",
        "idx",
        "offset",
        "position",
        "limit",
        "max",
        "min",
        "number",
        "version",
        "id",
        "type",
        "kind",
        "name",
        "label",
        "header",
        "url",
        "uri",
        "endpoint",
        "path",
        "file",
        "timeout",
        "delay",
        "interval",
        "duration",
        "attempt",
        "attempts",
        "retry",
        "retries",
        "port",
        "format",
        "pattern",
        "prefix",
        "suffix",
        "algorithm",
        "provider",
        "store",
        "policy",
        "mode",
        "enabled",
        "required");

    /// <summary>
    /// Koda gömülü sır aranırken kullanılan daha dar küme: "token"/"entropy" gibi
    /// kripto dışı bağlamda da sık geçen sözcükler buraya alınmadı.
    /// </summary>
    public static readonly ImmutableHashSet<string> EmbeddedSecret = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "key",
        "keys",
        "iv",
        "nonce",
        "salt",
        "secret",
        "password",
        "passphrase",
        "pwd");

    /// <summary>Adı camelCase/PascalCase/alt çizgi sınırlarından parçalara ayırır.</summary>
    public static ImmutableArray<string> Split(string name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return ImmutableArray<string>.Empty;
        }

        var segments = ImmutableArray.CreateBuilder<string>();
        var current = new StringBuilder();

        for (var index = 0; index < name.Length; index++)
        {
            var character = name[index];

            if (character is '_' or '-' or '.' or ' ')
            {
                Flush(segments, current);
                continue;
            }

            if (char.IsUpper(character))
            {
                var previous = index > 0 ? name[index - 1] : '\0';
                var next = index + 1 < name.Length ? name[index + 1] : '\0';

                // Küçükten büyüğe geçiş (keyBytes → key|Bytes) ya da büyük harf
                // dizisinin sonu (IVBytes → IV|Bytes) yeni parça başlatır.
                if (char.IsLower(previous)
                    || char.IsDigit(previous)
                    || (char.IsUpper(previous) && char.IsLower(next)))
                {
                    Flush(segments, current);
                }
            }

            current.Append(character);
        }

        Flush(segments, current);
        return segments.ToImmutable();
    }

    /// <summary>Addaki parçalardan biri sözcük kümesinde mi?</summary>
    public static bool Matches(string? name, ImmutableHashSet<string> vocabulary)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        if (vocabulary.Contains(name))
        {
            return true;
        }

        foreach (var segment in Split(name))
        {
            if (vocabulary.Contains(segment))
            {
                return true;
            }
        }

        return false;
    }

    private static void Flush(ImmutableArray<string>.Builder segments, StringBuilder current)
    {
        if (current.Length > 0)
        {
            segments.Add(current.ToString());
            current.Clear();
        }
    }
}
