using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Geçişte biriken görülmeleri envantere dönüştürür: aynı kimlikteki
/// görülmeleri birleştirir, varlık adını ve <c>bom-ref</c>'i üretir, kural
/// bulgularını varlıklara bağlar ve koda gömülü anahtar malzemesini ayrı
/// birer "ilişkili kriptografik malzeme" varlığı olarak ekler.
///
/// Varlık kimliği = aile + ilkel + mod + dolgu + anahtar boyu + eğri +
/// yineleme sayısı. Yani AES-256-CBC ile AES-ECB ayrı varlıklardır, aynı
/// yapılandırmanın on yerde kullanılması tek varlıktır (on konum).
/// </summary>
internal static class CryptoAssetFactory
{
    /// <summary>
    /// Koda gömülü anahtar malzemesini bildiren kural. Bu bulgular bir
    /// algoritma satırında değil, değerin yazıldığı satırda durur; bu yüzden
    /// envanterde kendi varlıklarını alırlar.
    /// </summary>
    private const string HardcodedSecretRuleId = "CRY003";

    public static CryptoInventory Build(
        IEnumerable<AssetSighting> sightings,
        IReadOnlyCollection<Finding> findings,
        Compilation compilation,
        CancellationToken cancellationToken = default)
    {
        var assets = new List<CryptoAsset>();

        foreach (var group in sightings
            .Where(sighting => sighting.Occurrences.Count > 0)
            .GroupBy(IdentityOf))
        {
            cancellationToken.ThrowIfCancellationRequested();
            assets.Add(AlgorithmAsset(group.Key, group));
        }

        assets.AddRange(MaterialAssets(findings, compilation, cancellationToken));

        var findingIndex = BuildFindingIndex(findings);

        var linked = assets
            .Select(asset => LinkFindings(asset, findingIndex))
            .OrderBy(asset => AssetTypeRank(asset.AssetType))
            .ThenBy(asset => asset.Name, StringComparer.Ordinal)
            .ThenBy(asset => asset.ModeName ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(asset => asset.PaddingName ?? string.Empty, StringComparer.Ordinal)
            .ThenBy(asset => asset.KeySizeBits ?? 0)
            .ThenBy(asset => asset.Iterations ?? 0)
            .ThenBy(asset => asset.Curve ?? string.Empty, StringComparer.Ordinal)
            .ToList();

        return new CryptoInventory
        {
            Assets = AssignBomRefs(linked),
            Collected = true,
        };
    }

    /// <summary>Varlık kimliği: aynı kimlikteki görülmeler tek varlıkta birleşir.</summary>
    private static AssetIdentity IdentityOf(AssetSighting sighting) => new(
        sighting.Info,
        StatusOf(sighting.Info, sighting.Mode),
        sighting.Mode,
        sighting.ModeName,
        sighting.Padding,
        sighting.PaddingName,
        sighting.KeySizeBits,
        sighting.Curve,
        sighting.Iterations);

    /// <summary>
    /// ECB modu, algoritma kendisi sağlam olsa bile yapılandırmayı klasik
    /// olarak zayıf yapar: AES-ECB blok desenlerini sızdırır.
    /// </summary>
    private static QuantumStatus StatusOf(CryptoAlgorithmInfo info, CryptoMode? mode)
        => mode == CryptoMode.Ecb ? QuantumStatus.ClassicallyWeak : info.QuantumStatus;

    private static CryptoAsset AlgorithmAsset(AssetIdentity identity, IEnumerable<AssetSighting> group)
    {
        var info = identity.Info;
        var occurrences = new Dictionary<(string, int, int), CryptoAssetOccurrence>();
        var functions = new HashSet<CryptoFunction>();

        foreach (var sighting in group)
        {
            foreach (var occurrence in sighting.Occurrences)
            {
                var key = (occurrence.File, occurrence.Line, occurrence.Column);

                if (!occurrences.TryGetValue(key, out var existing) || occurrence.Kind < existing.Kind)
                {
                    occurrences[key] = occurrence;
                }
            }

            foreach (var function in sighting.Functions)
            {
                functions.Add(function);
            }
        }

        var oid = info.AesParameterizedOid
            ? CryptoAssetCatalog.AesOid(identity.KeySizeBits, identity.Mode) ?? info.Oid
            : info.Oid;

        return new CryptoAsset
        {
            // bom-ref sıralama bittikten sonra atanır.
            BomRef = string.Empty,
            Name = DisplayName(info, identity.KeySizeBits, identity.Curve, identity.ModeName),
            Family = info.Family,
            AssetType = CryptoAssetType.Algorithm,
            Primitive = info.Primitive,
            QuantumStatus = identity.Status,
            KeySizeBits = identity.KeySizeBits,
            Mode = identity.Mode,
            ModeName = identity.ModeName,
            Padding = identity.Padding,
            PaddingName = identity.PaddingName,
            Curve = identity.Curve,
            Iterations = identity.Iterations,
            ParameterSetIdentifier = identity.KeySizeBits?.ToString(CultureInfo.InvariantCulture)
                ?? identity.Curve,
            ClassicalSecurityLevel = CryptoAssetCatalog.ClassicalSecurityLevel(
                info,
                identity.KeySizeBits,
                identity.Curve),
            NistQuantumSecurityLevel = CryptoAssetCatalog.NistQuantumSecurityLevel(info, identity.KeySizeBits),
            Oid = oid,
            Description = info.Description,
            Functions = functions.OrderBy(function => function).ToImmutableArray(),
            Occurrences = SortOccurrences(occurrences.Values),
        };
    }

    /// <summary>
    /// Varlığın görünen adı: aile, (adında yer alıyorsa) anahtar boyu, eğri ve
    /// şifreleme modu. "AES-256-GCM", "RSA-2048", "ECDSA-nistP256", "SHA-256".
    /// </summary>
    private static string DisplayName(
        CryptoAlgorithmInfo info,
        int? keySizeBits,
        string? curve,
        string? modeName)
    {
        var parts = new List<string> { info.Family };

        if (info.KeySizeInName && keySizeBits is { } keySize)
        {
            parts.Add(keySize.ToString(CultureInfo.InvariantCulture));
        }

        if (!string.IsNullOrEmpty(curve))
        {
            parts.Add(curve);
        }

        if (!string.IsNullOrEmpty(modeName) && IsCipher(info.Primitive))
        {
            parts.Add(modeName);
        }

        return string.Join("-", parts);
    }

    private static bool IsCipher(CryptoPrimitive primitive)
        => primitive is CryptoPrimitive.BlockCipher or CryptoPrimitive.StreamCipher or CryptoPrimitive.Ae;

    /// <summary>
    /// Koda gömülü anahtar malzemesi varlıkları. CRY003 bulguları, malzemenin
    /// türüne (anahtar, IV, salt, parola...) göre gruplanır; tür, bulgunun
    /// durduğu yerdeki bildirim/atama adından okunur.
    /// </summary>
    private static IEnumerable<CryptoAsset> MaterialAssets(
        IReadOnlyCollection<Finding> findings,
        Compilation compilation,
        CancellationToken cancellationToken)
    {
        var treesByPath = new Dictionary<string, SyntaxTree>(StringComparer.Ordinal);

        foreach (var tree in compilation.SyntaxTrees)
        {
            treesByPath[tree.FilePath] = tree;
        }

        var byType = new Dictionary<RelatedCryptoMaterialType, List<CryptoAssetOccurrence>>();

        foreach (var finding in findings)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!string.Equals(finding.RuleId, HardcodedSecretRuleId, StringComparison.Ordinal))
            {
                continue;
            }

            treesByPath.TryGetValue(finding.File, out var tree);
            var (materialType, symbol) = DescribeMaterial(tree, finding, cancellationToken);

            if (!byType.TryGetValue(materialType, out var list))
            {
                list = new List<CryptoAssetOccurrence>();
                byType[materialType] = list;
            }

            list.Add(new CryptoAssetOccurrence(
                finding.File,
                finding.Line,
                finding.Column,
                OffsetOf(tree, finding, cancellationToken),
                symbol,
                OccurrenceKind.Introduction));
        }

        foreach (var (materialType, occurrences) in byType)
        {
            var name = MaterialName(materialType);

            yield return new CryptoAsset
            {
                BomRef = string.Empty,
                Name = name,
                Family = name,
                AssetType = CryptoAssetType.RelatedCryptoMaterial,
                MaterialType = materialType,
                // Gömülü sır bugünün sorunudur, kuantumu beklemez.
                QuantumStatus = QuantumStatus.ClassicallyWeak,
                Description = "Değer kaynak kodda sabit: kaynağa erişen herkes görür ve "
                    + "anahtar döndürülemez.",
                Occurrences = SortOccurrences(occurrences),
            };
        }
    }

    /// <summary>
    /// Bulgunun durduğu yerdeki adı bulup malzeme türünü sınıflandırır:
    /// <c>_iv</c> → IV, <c>Salt</c> → salt, <c>ApiKey</c> → anahtar.
    /// Ad bulunamazsa genel "anahtar" kabul edilir.
    /// </summary>
    private static (RelatedCryptoMaterialType Type, string? Symbol) DescribeMaterial(
        SyntaxTree? tree,
        Finding finding,
        CancellationToken cancellationToken)
    {
        if (tree is null)
        {
            return (RelatedCryptoMaterialType.Key, null);
        }

        var token = tree.GetRoot(cancellationToken).FindToken(PositionOf(tree, finding, cancellationToken));
        var name = NearestDeclaredName(token.Parent);

        return (ClassifyMaterial(name), name);
    }

    /// <summary>Düğümden yukarı doğru, değeri tutan en yakın adlandırılmış bildirimin adı.</summary>
    private static string? NearestDeclaredName(SyntaxNode? node)
    {
        for (var current = node; current is not null; current = current.Parent)
        {
            switch (current)
            {
                case VariableDeclaratorSyntax declarator:
                    return declarator.Identifier.ValueText;

                case PropertyDeclarationSyntax property:
                    return property.Identifier.ValueText;

                case ParameterSyntax parameter:
                    return parameter.Identifier.ValueText;

                case AssignmentExpressionSyntax assignment:
                    return assignment.Left switch
                    {
                        MemberAccessExpressionSyntax member => member.Name.Identifier.ValueText,
                        IdentifierNameSyntax identifier => identifier.Identifier.ValueText,
                        ElementAccessExpressionSyntax
                        {
                            Expression: IdentifierNameSyntax element,
                        } => element.Identifier.ValueText,
                        _ => null,
                    };

                case MethodDeclarationSyntax method:
                    return method.Identifier.ValueText;
            }
        }

        return null;
    }

    private static RelatedCryptoMaterialType ClassifyMaterial(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return RelatedCryptoMaterialType.Key;
        }

        var segments = NameSegments.Split(name);

        bool Has(params string[] words)
            => segments.Any(segment => words.Contains(segment, StringComparer.OrdinalIgnoreCase));

        // Daha özgül olandan genele doğru: "ivKey" bir IV'dir.
        if (Has("iv", "ivs"))
        {
            return RelatedCryptoMaterialType.InitializationVector;
        }

        if (Has("nonce"))
        {
            return RelatedCryptoMaterialType.Nonce;
        }

        if (Has("salt"))
        {
            return RelatedCryptoMaterialType.Salt;
        }

        if (Has("seed", "entropy"))
        {
            return RelatedCryptoMaterialType.Seed;
        }

        if (Has("password", "passwords", "passphrase", "pwd"))
        {
            return RelatedCryptoMaterialType.Password;
        }

        if (Has("token", "tokens", "otp", "pin"))
        {
            return RelatedCryptoMaterialType.Token;
        }

        if (Has("credential", "credentials"))
        {
            return RelatedCryptoMaterialType.Credential;
        }

        if (Has("secret"))
        {
            return RelatedCryptoMaterialType.SecretKey;
        }

        return RelatedCryptoMaterialType.Key;
    }

    private static string MaterialName(RelatedCryptoMaterialType type) => type switch
    {
        RelatedCryptoMaterialType.InitializationVector => "Koda gömülü IV",
        RelatedCryptoMaterialType.Nonce => "Koda gömülü nonce",
        RelatedCryptoMaterialType.Salt => "Koda gömülü salt",
        RelatedCryptoMaterialType.Seed => "Koda gömülü tohum değeri",
        RelatedCryptoMaterialType.Password => "Koda gömülü parola",
        RelatedCryptoMaterialType.Token => "Koda gömülü token",
        RelatedCryptoMaterialType.Credential => "Koda gömülü kimlik bilgisi",
        RelatedCryptoMaterialType.SecretKey => "Koda gömülü gizli anahtar",
        _ => "Koda gömülü anahtar",
    };

    /// <summary>
    /// Bulguları konuma göre dizinler. Bir bulgu hem birincil satırında hem de
    /// değerin kullanıldığı satırlarda (<see cref="Finding.RelatedLines"/>)
    /// aranabilir olur: gömülü anahtar bulgusu literal satırında durur ama
    /// <c>aes.Key = ...</c> satırı üzerinden AES varlığına bağlanır.
    /// </summary>
    private static Dictionary<(string File, int Line), List<Finding>> BuildFindingIndex(
        IReadOnlyCollection<Finding> findings)
    {
        var index = new Dictionary<(string, int), List<Finding>>();

        void Add(string file, int line, Finding finding)
        {
            if (!index.TryGetValue((file, line), out var list))
            {
                list = new List<Finding>();
                index[(file, line)] = list;
            }

            if (!list.Contains(finding))
            {
                list.Add(finding);
            }
        }

        foreach (var finding in findings)
        {
            Add(finding.File, finding.Line, finding);

            if (finding.RelatedLines is { } relatedLines)
            {
                foreach (var line in relatedLines)
                {
                    Add(finding.File, line, finding);
                }
            }
        }

        return index;
    }

    private static CryptoAsset LinkFindings(
        CryptoAsset asset,
        Dictionary<(string File, int Line), List<Finding>> index)
    {
        var ruleIds = new SortedSet<string>(StringComparer.Ordinal);
        Severity? maxSeverity = null;

        foreach (var occurrence in asset.Occurrences)
        {
            if (!index.TryGetValue((occurrence.File, occurrence.Line), out var findings))
            {
                continue;
            }

            foreach (var finding in findings)
            {
                ruleIds.Add(finding.RuleId);
                maxSeverity = maxSeverity is { } current && current >= finding.Severity
                    ? current
                    : finding.Severity;
            }
        }

        return ruleIds.Count == 0
            ? asset
            : asset with
            {
                RelatedRuleIds = ruleIds.ToImmutableArray(),
                MaxFindingSeverity = maxSeverity,
            };
    }

    /// <summary>
    /// Sıralı varlıklara kararlı <c>bom-ref</c> atar: aynı kod aynı kimlikleri
    /// üretir, böylece iki CBOM çıktısı karşılaştırılabilir.
    /// </summary>
    private static ImmutableArray<CryptoAsset> AssignBomRefs(IReadOnlyList<CryptoAsset> assets)
    {
        var used = new HashSet<string>(StringComparer.Ordinal);
        var builder = ImmutableArray.CreateBuilder<CryptoAsset>(assets.Count);

        foreach (var asset in assets)
        {
            var prefix = asset.AssetType == CryptoAssetType.Algorithm
                ? "crypto/algorithm/"
                : "crypto/related-crypto-material/";

            var candidate = prefix + Slug(asset.Name);
            var bomRef = candidate;

            for (var suffix = 2; !used.Add(bomRef); suffix++)
            {
                bomRef = $"{candidate}-{suffix}";
            }

            builder.Add(asset with { BomRef = bomRef });
        }

        return builder.MoveToImmutable();
    }

    /// <summary>
    /// Adı kimlik parçasına indirger: küçük harf, Türkçe harfler
    /// karşılıklarına çevrilir, harf/rakam dışı her şey tek tireye düşer.
    /// </summary>
    private static string Slug(string name)
    {
        var builder = new StringBuilder(name.Length);

        foreach (var character in name)
        {
            var mapped = character switch
            {
                'ı' or 'İ' or 'i' or 'I' => 'i',
                'ş' or 'Ş' => 's',
                'ğ' or 'Ğ' => 'g',
                'ü' or 'Ü' => 'u',
                'ö' or 'Ö' => 'o',
                'ç' or 'Ç' => 'c',
                _ => char.ToLowerInvariant(character),
            };

            if (char.IsAsciiLetterOrDigit(mapped))
            {
                builder.Append(mapped);
            }
            else if (builder.Length > 0 && builder[^1] != '-')
            {
                builder.Append('-');
            }
        }

        return builder.ToString().Trim('-') is { Length: > 0 } slug ? slug : "unnamed";
    }

    private static ImmutableArray<CryptoAssetOccurrence> SortOccurrences(
        IEnumerable<CryptoAssetOccurrence> occurrences)
        => occurrences
            .OrderBy(occurrence => occurrence.File, StringComparer.Ordinal)
            .ThenBy(occurrence => occurrence.Line)
            .ThenBy(occurrence => occurrence.Column)
            .ToImmutableArray();

    private static int AssetTypeRank(CryptoAssetType type) => type switch
    {
        CryptoAssetType.Algorithm => 0,
        CryptoAssetType.Protocol => 1,
        CryptoAssetType.Certificate => 2,
        _ => 3,
    };

    private static int PositionOf(SyntaxTree tree, Finding finding, CancellationToken cancellationToken)
    {
        var text = tree.GetText(cancellationToken);

        if (finding.Line < 1 || finding.Line > text.Lines.Count)
        {
            return 0;
        }

        var line = text.Lines[finding.Line - 1];
        return Math.Clamp(line.Start + finding.Column - 1, line.Start, line.End);
    }

    private static int OffsetOf(SyntaxTree? tree, Finding finding, CancellationToken cancellationToken)
        => tree is null ? 0 : PositionOf(tree, finding, cancellationToken);

    /// <summary>Birleştirme anahtarı.</summary>
    private readonly record struct AssetIdentity(
        CryptoAlgorithmInfo Info,
        QuantumStatus Status,
        CryptoMode? Mode,
        string? ModeName,
        CryptoPadding? Padding,
        string? PaddingName,
        int? KeySizeBits,
        string? Curve,
        int? Iterations);
}
