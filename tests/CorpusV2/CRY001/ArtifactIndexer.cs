using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace Tailspin.Build.Artifacts;

public sealed record ArtifactEntry(string RelativePath, string Digest, string Scheme);

public sealed class ArtifactIndexer
{
    private static readonly IReadOnlyDictionary<string, Func<HashAlgorithm>> Schemes =
        new Dictionary<string, Func<HashAlgorithm>>(StringComparer.OrdinalIgnoreCase)
        {
            ["sha256"] = SHA256.Create,
            ["sha512"] = SHA512.Create,
            // EXPECT: CRY001
            ["compat"] = SHA1.Create,
        };

    private readonly string _scheme;

    public ArtifactIndexer(string scheme = "compat")
    {
        if (!Schemes.ContainsKey(scheme))
            throw new ArgumentOutOfRangeException(nameof(scheme), scheme, "Unknown digest scheme.");
        _scheme = scheme;
    }

    public IReadOnlyList<ArtifactEntry> Index(string root) =>
        Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories)
            .OrderBy(p => p, StringComparer.Ordinal)
            .Select(p => new ArtifactEntry(Path.GetRelativePath(root, p), Digest(p), _scheme))
            .ToList();

    public bool Verify(string root, ArtifactEntry entry) =>
        string.Equals(Digest(Path.Combine(root, entry.RelativePath)), entry.Digest, StringComparison.Ordinal);

    private string Digest(string path)
    {
        using HashAlgorithm algorithm = Schemes[_scheme]();
        using FileStream stream = File.OpenRead(path);
        return Convert.ToBase64String(algorithm.ComputeHash(stream));
    }
}
