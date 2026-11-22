using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.Text;

namespace CryptoScan.Core.Scanning;

/// <summary>Taranan kaynaklardan, semantic model üretebilen bir Roslyn derlemesi kurar.</summary>
public static class CompilationFactory
{
    private const string AssemblyName = "CryptoScan.Target";

    private static readonly CSharpParseOptions ParseOptions = new(
        LanguageVersion.Latest,
        DocumentationMode.Parse,
        SourceCodeKind.Regular);

    private static readonly Lazy<ImmutableArray<MetadataReference>> FrameworkReferences =
        new(LoadFrameworkReferences, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>Hedef kodun derlemesi ve dosya başına sözdizimi ağaçları.</summary>
    public sealed record ParsedSources(CSharpCompilation Compilation, ImmutableArray<SyntaxTree> Trees);

    public static ParsedSources Create(IEnumerable<SourceFile> sources, CancellationToken cancellationToken = default)
    {
        var trees = ImmutableArray.CreateBuilder<SyntaxTree>();

        foreach (var source in sources)
        {
            cancellationToken.ThrowIfCancellationRequested();
            trees.Add(CSharpSyntaxTree.ParseText(
                SourceText.From(source.Text),
                ParseOptions,
                path: source.DisplayPath,
                cancellationToken: cancellationToken));
        }

        var options = new CSharpCompilationOptions(
            OutputKind.DynamicallyLinkedLibrary,
            allowUnsafe: true,
            // Hedef kodun kendi uyarı/hata ayarları bizi ilgilendirmiyor: amaç sembol çözümlemek.
            generalDiagnosticOption: ReportDiagnostic.Suppress,
            nullableContextOptions: NullableContextOptions.Disable);

        var treeArray = trees.ToImmutable();
        var compilation = CSharpCompilation.Create(
            AssemblyName,
            treeArray,
            FrameworkReferences.Value,
            options);

        return new ParsedSources(compilation, treeArray);
    }

    /// <summary>
    /// .NET BCL referansları: tarayıcının kendi çalıştığı paylaşılan çerçevenin
    /// tüm assembly dosyaları. Böylece hedef kodda System.Security.Cryptography
    /// tipleri gerçek sembollere çözümlenir.
    /// </summary>
    private static ImmutableArray<MetadataReference> LoadFrameworkReferences()
    {
        var builder = ImmutableArray.CreateBuilder<MetadataReference>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var path in FrameworkAssemblyPaths())
        {
            if (!seen.Add(Path.GetFileNameWithoutExtension(path)))
            {
                continue;
            }

            try
            {
                builder.Add(MetadataReference.CreateFromFile(path));
            }
            catch (IOException)
            {
                // Okunamayan dosyayı atla: eksik referans en kötü halde çözümlenemeyen sembol demek.
            }
            catch (BadImageFormatException)
            {
                // Yönetilmeyen (native) dosya.
            }
        }

        return builder.ToImmutable();
    }

    private static IEnumerable<string> FrameworkAssemblyPaths()
    {
        // Yükleyicinin güvendiği assembly listesi: yalnızca yönetilen dosyaları içerir,
        // yani klasörü tarayınca karşılaşılan native DLL'ler (coreclr, clrjit, ...) yoktur.
        var trusted = (AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES") as string)?
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Where(path => path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        if (trusted is { Length: > 0 })
        {
            // Listede tarayıcının kendi bağımlılıkları da var (Roslyn, test koşucusu...).
            // Hedef kodun yalnızca BCL görmesi için paylaşılan çerçeve klasörüne indir.
            var frameworkDirectory = trusted
                .Where(path => string.Equals(
                    Path.GetFileNameWithoutExtension(path),
                    "System.Private.CoreLib",
                    StringComparison.OrdinalIgnoreCase))
                .Select(Path.GetDirectoryName)
                .FirstOrDefault(directory => !string.IsNullOrEmpty(directory));

            if (frameworkDirectory is null)
            {
                return trusted;
            }

            return trusted.Where(path => string.Equals(
                Path.GetDirectoryName(path),
                frameworkDirectory,
                StringComparison.OrdinalIgnoreCase));
        }

        // Liste yoksa (tek dosya olarak yayınlanmış çalıştırmalar) klasörü tara;
        // bu yolda native dosyaları ayıklamak bize kalıyor.
        var runtimeDirectory = Path.GetDirectoryName(typeof(object).Assembly.Location);
        if (!string.IsNullOrEmpty(runtimeDirectory) && Directory.Exists(runtimeDirectory))
        {
            return Directory.EnumerateFiles(runtimeDirectory, "*.dll").Where(IsManagedAssembly);
        }

        return Array.Empty<string>();
    }

    private static bool IsManagedAssembly(string path)
    {
        try
        {
            System.Reflection.AssemblyName.GetAssemblyName(path);
            return true;
        }
        catch (BadImageFormatException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }
}
