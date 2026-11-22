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
    /// Sayı olarak da tutulabilen güvenlik değerleri: tek kullanımlık kod, PIN,
    /// sayısal token. Kriptografik anahtar/IV/salt hiçbir zaman tek bir sayı
    /// olmadığı için onlar bu kümede yok.
    /// </summary>
    public static readonly ImmutableHashSet<string> NumericSecurityValue = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "token",
        "tokens",
        "otp",
        "pin",
        "password",
        "passwords",
        "pwd",
        "credential",
        "credentials");

    /// <summary>
    /// Güvenlik amaçlı üretilen değerler: anahtar malzemesinin yanında token,
    /// tek kullanımlık kod ve kimlik bilgileri.
    /// </summary>
    public static readonly ImmutableHashSet<string> SecurityPurpose = KeyMaterial
        .Union(NumericSecurityValue)
        .Union(new[] { "apikey" });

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
    /// "Anahtar" sözcüğünü kriptografik olmayan anlamda niteleyen sözcükler:
    /// <c>answerKey</c> (cevap anahtarı), <c>cacheKey</c>, <c>sortKey</c>,
    /// <c>primaryKey</c>, <c>partitionKey</c>, <c>keyPress</c>. Bunlar arama/
    /// sıralama/eşleme anahtarıdır, anahtar malzemesi değildir.
    /// </summary>
    public static readonly ImmutableHashSet<string> NonSecurityQualifier = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "answer",
        "answers",
        "question",
        "cache",
        "sort",
        "order",
        "lookup",
        "primary",
        "foreign",
        "composite",
        "partition",
        "row",
        "column",
        "group",
        "dictionary",
        "map",
        "route",
        "resource",
        "translation",
        "display",
        "press",
        "board",
        "shortcut",
        "hot",
        "word",
        "words",
        "correlation",
        "idempotency");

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

    /// <summary>
    /// Değeri taşıyan, kendisi anlam değiştirmeyen son ekler: <c>keyBytes</c>,
    /// <c>saltValue</c>, <c>ivBuffer</c>. Bunlarda baş ad bir önceki parçadır.
    /// </summary>
    private static readonly ImmutableHashSet<string> ValueSuffixes = ImmutableHashSet.Create(
        StringComparer.OrdinalIgnoreCase,
        "bytes",
        "byte",
        "value",
        "values",
        "buffer",
        "buf",
        "data",
        "string",
        "text",
        "array",
        "chars",
        "material",
        "blob",
        "raw",
        // Baş adı değiştirmeyen çağrı/uygulama ekleri: CreateTokenAsync bir token üretir.
        "async",
        "task",
        "core",
        "impl",
        "internal");

    /// <summary>
    /// Adın <em>baş adı</em> (İngilizce bileşik adlarda son parça) sözcük kümesinde mi?
    ///
    /// Bir ad neyi adlandırdığını son parçasıyla söyler: <c>tokenColour</c> bir renktir,
    /// <c>keySize</c> bir boyuttur, <c>passwordHash</c> bir özettir — hiçbiri anahtar
    /// malzemesi değil. <c>apiToken</c>, <c>rgbIV</c>, <c>masterPassword</c> ise
    /// doğrudan değerin kendisidir. Değer taşıyan son ekler (<c>keyBytes</c>,
    /// <c>saltValue</c>) atlanıp bir önceki parçaya bakılır.
    /// </summary>
    public static bool HeadMatches(string? name, ImmutableHashSet<string> vocabulary)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        if (vocabulary.Contains(name))
        {
            return true;
        }

        var segments = Split(name);

        for (var index = segments.Length - 1; index >= 0; index--)
        {
            if (vocabulary.Contains(segments[index]))
            {
                return true;
            }

            // Yalnızca değer taşıyan son ekleri atlayıp geriye bakmayı sürdür.
            if (!ValueSuffixes.Contains(segments[index]))
            {
                return false;
            }
        }

        return false;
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
