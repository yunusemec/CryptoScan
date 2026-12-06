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
    /// Etiketleri koddan ayrı bir manifest dosyasından okur (v4'ten itibaren, K-35):
    /// başlık satırı <c>file,rule,line</c>; her ihlal bir satır, temiz dosya için
    /// <c>rule = NONE</c> ve boş satır numarası. Yol, corpus köküne göre ve "/" ayırıcılı.
    /// Manifestte olmayan ya da manifestte olup diskte olmayan dosya sorun olarak raporlanır.
    /// </summary>
    public static IReadOnlyList<FileExpectations> ParseManifest(string manifestText, IEnumerable<string> displayPaths)
    {
        var labels = new Dictionary<string, List<ExpectedLabel>>(StringComparer.Ordinal);
        var clean = new HashSet<string>(StringComparer.Ordinal);
        var manifestProblems = new List<string>();
        var lines = manifestText.Replace("\r\n", "\n").Split('\n');

        if (lines.Length == 0 || !string.Equals(lines[0].Trim().TrimStart('﻿'), "file,rule,line", StringComparison.OrdinalIgnoreCase))
        {
            manifestProblems.Add("manifest: ilk satir 'file,rule,line' olmali.");
        }

        for (var index = 1; index < lines.Length; index++)
        {
            var row = lines[index].Trim();
            if (row.Length == 0)
            {
                continue;
            }

            var parts = row.Split(',');
            if (parts.Length != 3)
            {
                manifestProblems.Add($"manifest:{index + 1}: uc alan bekleniyor: {row}");
                continue;
            }

            var file = parts[0].Trim().Replace('\\', '/');
            var rule = parts[1].Trim().ToUpperInvariant();

            if (rule == "NONE")
            {
                clean.Add(file);
                continue;
            }

            if (!int.TryParse(parts[2].Trim(), out var line) || line < 1)
            {
                manifestProblems.Add($"manifest:{index + 1}: gecersiz satir numarasi: {row}");
                continue;
            }

            if (!labels.TryGetValue(file, out var list))
            {
                labels[file] = list = new List<ExpectedLabel>();
            }

            list.Add(new ExpectedLabel(file, rule, line, LabelLine: 0));
        }

        var result = new List<FileExpectations>();
        var seen = new HashSet<string>(StringComparer.Ordinal);

        foreach (var path in displayPaths)
        {
            seen.Add(path);
            var fileLabels = labels.TryGetValue(path, out var list) ? list : new List<ExpectedLabel>();
            var isClean = clean.Contains(path);
            var problems = new List<string>();

            if (!isClean && fileLabels.Count == 0)
            {
                problems.Add($"{path}: manifestte yok (ne ihlal ne NONE).");
            }

            if (isClean && fileLabels.Count > 0)
            {
                problems.Add($"{path}: manifestte hem NONE hem {fileLabels.Count} ihlal var.");
            }

            result.Add(new FileExpectations(path, fileLabels, isClean, problems));
        }

        foreach (var file in labels.Keys.Concat(clean).Distinct().Where(file => !seen.Contains(file)))
        {
            manifestProblems.Add($"manifest: {file} diskte yok.");
        }

        // Manifest düzeyindeki sorunlar ilk dosyanın sorun listesine eklenir: sayılar
        // (dosya sayısı vb.) sahte bir girdiyle bozulmasın, sorunlar yine raporlansın.
        if (manifestProblems.Count > 0)
        {
            if (result.Count == 0)
            {
                result.Add(new FileExpectations("(manifest)", Array.Empty<ExpectedLabel>(), false, manifestProblems));
            }
            else
            {
                result[0] = result[0] with { Problems = result[0].Problems.Concat(manifestProblems).ToArray() };
            }
        }

        return result;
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
