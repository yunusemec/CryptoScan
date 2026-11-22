using System.Collections.Immutable;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules;

/// <summary>
/// Belirli bir algoritma ailesinin kullanımını arayan kuralların ortak gövdesi
/// (CRY001 ve CRY005 bunu paylaşır). Dört yoldan tespit yapar, hepsi sembol
/// çözümlemesiyle — kaynak metninde algoritma adı aramaz:
///
///   1. <c>new MD5CryptoServiceProvider()</c> — nesne oluşturma; tip, aile taban
///      zincirinden tanınır, bu yüzden türetilmiş ve alias'lı yazımlar da yakalanır.
///   2. <c>MD5.Create()</c>, <c>SHA1.HashData(...)</c> — aile tipi üzerindeki statik
///      çağrılar (fabrika ve tek seferlik yardımcılar).
///   3. Dönüş tipi aileden olan çerçeve çağrıları — <c>cert.GetRSAPrivateKey()</c> gibi.
///      Yalnızca çerçeve metotları: hedef kodun kendi yardımcı metodu, içindeki
///      gerçek oluşturma satırında zaten bildirilir, iki kez saymamak için.
///   4. Algoritmanın adıyla seçilmesi — <c>HashAlgorithm.Create("SHA1")</c>,
///      <c>CryptoConfig.CreateFromName("MD5")</c>, <c>HashAlgorithmName.SHA1</c>.
///
/// Bulgu, algoritmanın <em>oluşturulduğu/seçildiği</em> satıra konur. Nesnenin
/// sonraki kullanımları (<c>md5.ComputeHash(...)</c>) ayrıca bildirilmez; aksi
/// halde tek sorun için birden fazla bulgu çıkardı.
/// </summary>
public abstract class AlgorithmFamilyRule : ICryptoRule
{
    public abstract string RuleId { get; }

    public abstract string Title { get; }

    public abstract Severity DefaultSeverity { get; }

    /// <summary>Aile tiplerinin System.Security.Cryptography altındaki kısa adları.</summary>
    protected abstract ImmutableArray<string> FamilySimpleNames { get; }

    /// <summary>Adıyla seçildiğinde bulgu üretecek, normalize edilmiş algoritma adları.</summary>
    protected abstract ImmutableHashSet<string> SelectableAlgorithmNames { get; }

    /// <summary>Tip/örnek oluşturma bulgusunun mesajı.</summary>
    protected abstract string CreationMessage(string algorithm);

    /// <summary>Algoritmanın adıyla seçilmesi bulgusunun mesajı.</summary>
    protected abstract string SelectionMessage(string algorithm);

    public void Analyze(RuleContext context)
    {
        var table = CryptoTypeTable.For(context.Compilation);
        var families = table.CryptoTypes(FamilySimpleNames);

        if (families.IsEmpty)
        {
            // Hedef kod System.Security.Cryptography tiplerini hiç tanımıyor.
            return;
        }

        foreach (var node in context.Root.DescendantNodes())
        {
            context.CancellationToken.ThrowIfCancellationRequested();

            switch (node)
            {
                case ObjectCreationExpressionSyntax creation:
                    AnalyzeCreation(context, creation, creation.Type, families);
                    break;

                case ImplicitObjectCreationExpressionSyntax implicitCreation:
                    AnalyzeCreation(context, implicitCreation, implicitCreation, families);
                    break;

                case InvocationExpressionSyntax invocation:
                    AnalyzeInvocation(context, invocation, families);
                    break;

                case MemberAccessExpressionSyntax memberAccess:
                    AnalyzeMemberAccess(context, memberAccess, families);
                    break;
            }
        }
    }

    /// <summary>new MD5CryptoServiceProvider(), new HMACSHA1(key), new HashAlgorithmName("MD5")</summary>
    private void AnalyzeCreation(
        RuleContext context,
        BaseObjectCreationExpressionSyntax creation,
        SyntaxNode reportNode,
        ImmutableArray<INamedTypeSymbol> families)
    {
        var createdType = context.SemanticModel.GetTypeInfo(creation, context.CancellationToken).Type;

        if (CryptoTypeTable.MatchFamily(createdType, families) is { } family)
        {
            context.ReportOnce(reportNode, CreationMessage(Label(family, createdType)), Label(family, createdType));
            return;
        }

        if (context.SemanticModel.GetSymbolInfo(creation, context.CancellationToken).Symbol is IMethodSymbol constructor)
        {
            AnalyzeAlgorithmNameArguments(context, constructor, creation.ArgumentList);
        }
    }

    /// <summary>MD5.Create(), SHA1.HashData(...), cert.GetRSAPrivateKey(), HashAlgorithm.Create("MD5")</summary>
    private void AnalyzeInvocation(
        RuleContext context,
        InvocationExpressionSyntax invocation,
        ImmutableArray<INamedTypeSymbol> families)
    {
        if (context.SemanticModel.GetSymbolInfo(invocation, context.CancellationToken).Symbol
            is not IMethodSymbol method)
        {
            return;
        }

        var reportNode = (SyntaxNode?)ExpressionContext.SplitInvocation(invocation).Name ?? invocation;

        // Aile tipi üzerindeki statik çağrı: fabrika (MD5.Create) ya da tek
        // seferlik yardımcı (SHA1.HashData). Algoritmayı taşıyan tip, çağrının
        // dönüş tipi değil, metodun tanımlandığı tiptir.
        var (family, concreteType) = method.IsStatic
            && CryptoTypeTable.MatchFamily(method.ContainingType, families) is { } staticFamily
            ? (staticFamily, (ITypeSymbol)method.ContainingType)
            : (null, null);

        // Dönüş tipi aileden olan çerçeve çağrısı (sertifikadan anahtar alma dahil).
        // Yalnızca çerçeve metotları: hedef kodun kendi yardımcısı, içindeki gerçek
        // oluşturma satırında zaten bildirilir.
        if (family is null
            && CryptoTypeTable.IsFrameworkSymbol(method)
            && CryptoTypeTable.MatchFamily(method.ReturnType, families) is { } returnFamily)
        {
            (family, concreteType) = (returnFamily, method.ReturnType);
        }

        if (family is not null)
        {
            var algorithm = Label(family, concreteType);
            context.ReportOnce(reportNode, CreationMessage(algorithm), algorithm);
            return;
        }

        AnalyzeAlgorithmNameArguments(context, method, invocation.ArgumentList);
    }

    /// <summary>
    /// HashAlgorithmName.SHA1 / CngAlgorithm.MD5 gibi, algoritmayı adıyla belirten
    /// çerçeve üyeleri ve cert.PrivateKey gibi aile tipinde değer veren özellikler.
    /// </summary>
    private void AnalyzeMemberAccess(
        RuleContext context,
        MemberAccessExpressionSyntax memberAccess,
        ImmutableArray<INamedTypeSymbol> families)
    {
        var symbol = context.SemanticModel.GetSymbolInfo(memberAccess, context.CancellationToken).Symbol;

        if (symbol is not (IFieldSymbol or IPropertySymbol)
            || !CryptoTypeTable.IsFrameworkSymbol(symbol)
            || !CryptoTypeTable.IsInCryptographyNamespace(symbol))
        {
            return;
        }

        if (ExpressionContext.IsNonConfiguringUse(ExpressionContext.WholeExpression(memberAccess.Name)))
        {
            return;
        }

        var memberType = symbol switch
        {
            IFieldSymbol field => field.Type,
            IPropertySymbol property => property.Type,
            _ => null,
        };

        // cert.PrivateKey gibi, doğrudan aile tipinde bir anahtar nesnesi veren üyeler.
        if (CryptoTypeTable.MatchFamily(memberType, families) is { } family)
        {
            var algorithm = Label(family, memberType);
            context.ReportOnce(memberAccess.Name, CreationMessage(algorithm), algorithm);
            return;
        }

        // HashAlgorithmName.SHA1: üyenin adı algoritmayı belirtiyor.
        var normalized = AlgorithmNames.Normalize(symbol.Name);
        if (normalized is not null && SelectableAlgorithmNames.Contains(normalized))
        {
            context.ReportOnce(memberAccess.Name, SelectionMessage(symbol.Name), symbol.Name);
        }
    }

    /// <summary>
    /// Çağrının argümanlarından biri, bir kriptografi API'sine algoritma adı olarak
    /// gidiyor ve o ad zayıf bir algoritmayı mı gösteriyor? Argümanın sabit değeri
    /// semantic model'den alınır, bu yüzden <c>const</c> üzerinden verilen ad da çözülür.
    /// </summary>
    private void AnalyzeAlgorithmNameArguments(
        RuleContext context,
        IMethodSymbol method,
        BaseArgumentListSyntax? argumentList)
    {
        if (argumentList is null || SelectableAlgorithmNames.IsEmpty)
        {
            return;
        }

        foreach (var argument in argumentList.Arguments)
        {
            if (ArgumentBinding.Parameter(method, argument) is not { } parameter
                || !AlgorithmNames.IsAlgorithmSelector(parameter))
            {
                continue;
            }

            var constant = context.SemanticModel.GetConstantValue(argument.Expression, context.CancellationToken);
            if (!constant.HasValue || constant.Value is not string value)
            {
                continue;
            }

            var normalized = AlgorithmNames.Normalize(value);
            if (normalized is not null && SelectableAlgorithmNames.Contains(normalized))
            {
                context.ReportOnce(argument.Expression, SelectionMessage(value), value);
            }
        }
    }

    /// <summary>Bulguda görünecek algoritma adı: aile adı, tanınmıyorsa somut tipin adı.</summary>
    private static string Label(INamedTypeSymbol family, ITypeSymbol? concreteType)
    {
        var familyName = SymbolHelpers.FriendlyAlgorithmName(family);

        // Aile soyut bir taban ise (AsymmetricAlgorithm) somut tip daha bilgilendirici.
        if (concreteType is not INamedTypeSymbol { TypeKind: TypeKind.Class, IsAbstract: false }
            || SymbolEqualityComparer.Default.Equals(family, concreteType)
            || !family.IsAbstract)
        {
            return familyName;
        }

        var concreteName = SymbolHelpers.FriendlyAlgorithmName(concreteType);
        return string.Equals(concreteName, familyName, StringComparison.Ordinal)
            ? familyName
            : $"{concreteName} ({familyName})";
    }
}
