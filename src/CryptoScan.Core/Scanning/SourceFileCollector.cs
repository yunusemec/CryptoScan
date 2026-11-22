using System.Collections.Immutable;

namespace CryptoScan.Core.Scanning;

/// <summary>Bir klasör (veya tek dosya) altındaki C# kaynaklarını toplar.</summary>
public static class SourceFileCollector
{
    /// <summary>Taranmayan klasörler: derleme çıktıları ve araç klasörleri.</summary>
    private static readonly ImmutableHashSet<string> SkippedDirectoryNames =
        ImmutableHashSet.Create(
            StringComparer.OrdinalIgnoreCase,
            "bin",
            "obj",
            ".git",
            ".vs",
            ".idea",
            "node_modules",
            "packages",
            "TestResults");

    /// <summary>
    /// <paramref name="rootPath"/> bir klasörse altındaki tüm .cs dosyalarını,
    /// tek bir .cs dosyasıysa yalnızca onu döndürür. Yollar köke göre verilir.
    /// </summary>
    public static ImmutableArray<SourceFile> Collect(string rootPath, CancellationToken cancellationToken = default)
    {
        if (System.IO.File.Exists(rootPath))
        {
            var singleRoot = Path.GetDirectoryName(Path.GetFullPath(rootPath)) ?? ".";
            return ImmutableArray.Create(Read(Path.GetFullPath(rootPath), singleRoot));
        }

        if (!Directory.Exists(rootPath))
        {
            throw new DirectoryNotFoundException($"Taranacak yol bulunamadı: {rootPath}");
        }

        var root = Path.GetFullPath(rootPath);
        var builder = ImmutableArray.CreateBuilder<SourceFile>();

        foreach (var path in EnumerateCSharpFiles(root, cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            builder.Add(Read(path, root));
        }

        return builder
            .OrderBy(file => file.DisplayPath, StringComparer.Ordinal)
            .ToImmutableArray();
    }

    private static IEnumerable<string> EnumerateCSharpFiles(string directory, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        foreach (var file in Directory.EnumerateFiles(directory, "*.cs", SearchOption.TopDirectoryOnly))
        {
            yield return file;
        }

        foreach (var subDirectory in Directory.EnumerateDirectories(directory))
        {
            var name = Path.GetFileName(subDirectory);
            if (SkippedDirectoryNames.Contains(name))
            {
                continue;
            }

            foreach (var file in EnumerateCSharpFiles(subDirectory, cancellationToken))
            {
                yield return file;
            }
        }
    }

    private static SourceFile Read(string fullPath, string root)
        => new(ToDisplayPath(fullPath, root), System.IO.File.ReadAllText(fullPath));

    /// <summary>Köke göre, işletim sisteminden bağımsız olacak şekilde "/" ayırıcılı yol.</summary>
    public static string ToDisplayPath(string fullPath, string root)
    {
        var relative = Path.GetRelativePath(root, fullPath);
        return relative.Replace(Path.DirectorySeparatorChar, '/').Replace(Path.AltDirectorySeparatorChar, '/');
    }
}
