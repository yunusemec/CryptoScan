using System.Text.RegularExpressions;

namespace CryptoScan.Evaluate;

/// <summary>
/// Corpus dosyalarındaki <c>// EXPECT:</c> etiketlerini okur.
///
/// Etiket sözleşmesi (tests/Corpus/README.md):
///   - <c>// EXPECT: CRY00X</c> → hemen altındaki satır o kuralı ihlal ediyor.
///     Aynı satır için birden fazla etiket alt alta durabilir.
///   - <c>// EXPECT: NONE</c> → dosyada hiç ihlal yok.
///
/// Bu sınıf yalnızca yorum etiketlerini okur; kripto tespitiyle ilgisi yoktur,
/// bu yüzden burada düzenli ifade kullanmak uygundur.
/// </summary>
public static partial class LabelParser
{
    [GeneratedRegex(@"^\s*//\s*EXPECT:\s*(?<value>[A-Za-z0-9_]+)\s*$", RegexOptions.CultureInvariant)]
    private static partial Regex LabelPattern();

    public static FileExpectations Parse(string displayPath, string text)
    {
        var lines = text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n');
        var labels = new List<ExpectedLabel>();
        var problems = new List<string>();
        var declaredClean = false;

        for (var index = 0; index < lines.Length; index++)
        {
            var match = LabelPattern().Match(lines[index]);
            if (!match.Success)
            {
                continue;
            }

            var value = match.Groups["value"].Value;
            var labelLine = index + 1;

            if (string.Equals(value, "NONE", StringComparison.OrdinalIgnoreCase))
            {
                declaredClean = true;

                if (labelLine != 1)
                {
                    problems.Add($"{displayPath}:{labelLine}: EXPECT: NONE dosyanin ilk satirinda degil.");
                }

                continue;
            }

            var targetLine = FindTargetLine(lines, index);
            if (targetLine is null)
            {
                problems.Add($"{displayPath}:{labelLine}: EXPECT: {value} etiketinin altinda kod satiri yok.");
                continue;
            }

            labels.Add(new ExpectedLabel(displayPath, value.ToUpperInvariant(), targetLine.Value, labelLine));
        }

        if (declaredClean && labels.Count > 0)
        {
            problems.Add(
                $"{displayPath}: dosya EXPECT: NONE ile temiz ilan edilmis ama {labels.Count} ihlal etiketi de var.");
        }

        return new FileExpectations(displayPath, labels, declaredClean, problems);
    }

    /// <summary>
    /// Etiketin işaret ettiği satır: etiketin altındaki, kendisi etiket olmayan
    /// ve boş olmayan ilk satır.
    /// </summary>
    private static int? FindTargetLine(string[] lines, int labelIndex)
    {
        for (var index = labelIndex + 1; index < lines.Length; index++)
        {
            if (LabelPattern().IsMatch(lines[index]) || string.IsNullOrWhiteSpace(lines[index]))
            {
                continue;
            }

            return index + 1;
        }

        return null;
    }
}
