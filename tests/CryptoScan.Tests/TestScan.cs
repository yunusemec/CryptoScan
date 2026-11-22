using System.Collections.Immutable;
using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Tests;

/// <summary>
/// Testler için bellek içi tarama yardımcıları. Corpus dosyaları testlerde
/// kullanılmaz: corpus yalnızca ölçüm içindir.
/// </summary>
internal static class TestScan
{
    public const string DefaultPath = "Test.cs";

    public static ImmutableArray<Finding> Run(string source, string path = DefaultPath)
        => new CryptoScanner()
            .ScanSources(new[] { new SourceFile(path, source) })
            .Findings;

    /// <summary>Kaynak içinde <paramref name="needle"/> metnini içeren ilk satırın 1 tabanlı numarası.</summary>
    public static int LineOf(string source, string needle)
    {
        var lines = source.Replace("\r\n", "\n").Split('\n');

        for (var index = 0; index < lines.Length; index++)
        {
            if (lines[index].Contains(needle, StringComparison.Ordinal))
            {
                return index + 1;
            }
        }

        throw new InvalidOperationException($"Kaynakta bulunamadi: {needle}");
    }
}
