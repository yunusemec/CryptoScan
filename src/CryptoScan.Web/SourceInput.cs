using System.IO.Compression;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Web;

/// <summary>Tarayıcıdan gelen tek dosya: göreli yol ve içerik.</summary>
public sealed record UploadedFile(string Path, string Text);

/// <summary>Kullanıcının girdisi geçersiz (boş, çok büyük, bozuk zip). İleti kullanıcıya gösterilir.</summary>
public sealed class InputException(string message) : Exception(message);

/// <summary>
/// Web arayüzünün girdisini tarayıcının <see cref="SourceFile"/> listesine çevirir.
/// Yollar temizlenir (mutlak yol, "..", ters bölü), yalnızca .cs dosyaları alınır,
/// boyut sınırları uygulanır. Diske hiçbir şey yazılmaz.
/// </summary>
public static class SourceInput
{
    public const int MaxFiles = 500;

    /// <summary>Tüm dosyaların toplam karakter sınırı (yaklaşık 8 MB kaynak).</summary>
    public const int MaxTotalChars = 8_000_000;

    /// <summary>Zip içindeki tek bir girdinin açılmış boyut sınırı.</summary>
    public const long MaxZipEntryBytes = 2_000_000;

    private static readonly string[] SkippedFolders = { "bin", "obj", ".git", ".vs", "node_modules", "packages" };

    public static IReadOnlyList<SourceFile> FromFiles(IEnumerable<UploadedFile>? files)
    {
        var result = new List<SourceFile>();
        foreach (var file in files ?? Enumerable.Empty<UploadedFile>())
        {
            var path = CleanPath(file.Path);
            if (path is null || file.Text is null)
            {
                continue;
            }

            result.Add(new SourceFile(path, file.Text));
        }

        return Validate(result);
    }

    public static IReadOnlyList<SourceFile> FromZip(string base64)
    {
        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            throw new InputException("Zip dosyası okunamadı (geçersiz veri).");
        }

        var result = new List<SourceFile>();
        try
        {
            using var archive = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read);
            foreach (var entry in archive.Entries)
            {
                var path = CleanPath(entry.FullName);
                if (path is null)
                {
                    continue;
                }

                if (entry.Length > MaxZipEntryBytes)
                {
                    throw new InputException($"{path} çok büyük ({entry.Length / 1024} KB); dosya başına sınır {MaxZipEntryBytes / 1024} KB.");
                }

                using var reader = new StreamReader(entry.Open());
                result.Add(new SourceFile(path, reader.ReadToEnd()));
                if (result.Count > MaxFiles)
                {
                    break;
                }
            }
        }
        catch (InvalidDataException)
        {
            throw new InputException("Zip dosyası açılamadı.");
        }

        return Validate(result);
    }

    /// <summary>
    /// Yolu "/" ayırıcılı, göreli ve ".." içermeyen hâle getirir. .cs olmayan ya da
    /// derleme çıktısı klasöründeki dosyalar için null.
    /// </summary>
    public static string? CleanPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var segments = raw.Replace('\\', '/')
            .Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(segment => segment is not ("." or ".."))
            .Select(segment => segment.Replace(":", string.Empty))
            .Where(segment => segment.Length > 0)
            .ToArray();

        if (segments.Length == 0 || !segments[^1].EndsWith(".cs", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        if (segments.Take(segments.Length - 1).Any(segment => SkippedFolders.Contains(segment, StringComparer.OrdinalIgnoreCase)))
        {
            return null;
        }

        return string.Join('/', segments);
    }

    private static IReadOnlyList<SourceFile> Validate(List<SourceFile> files)
    {
        var unique = files
            .GroupBy(file => file.DisplayPath, StringComparer.Ordinal)
            .Select(group => group.Last())
            .OrderBy(file => file.DisplayPath, StringComparer.Ordinal)
            .ToArray();

        if (unique.Length == 0)
        {
            throw new InputException("Taranacak .cs dosyası yok.");
        }

        if (unique.Length > MaxFiles)
        {
            throw new InputException($"En çok {MaxFiles} dosya taranabilir.");
        }

        if (unique.Sum(file => (long)file.Text.Length) > MaxTotalChars)
        {
            throw new InputException("Kaynak toplamı çok büyük (sınır yaklaşık 8 MB). Büyük projeleri komut satırıyla tarayın.");
        }

        return unique;
    }
}
