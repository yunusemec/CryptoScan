using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Envanter geçişi: taranan kodda geçen <em>tüm</em> kriptografik varlıkları
/// toplar — güvenli olanlar da dahil. Kural motorundan bağımsızdır; kuralların
/// bulgularını yalnızca varlıklarla eşleştirmek için okur, onları değiştirmez.
///
/// Geçiş iki aşamalıdır:
///   1. <b>Tanıtım</b> (<see cref="CollectIntroductions"/>) — algoritmanın koda
///      girdiği yerler: nesne oluşturma, fabrika/tek seferlik statik çağrı,
///      çerçeveden algoritma döndüren üyeler, adıyla seçim ve tip argümanı.
///      Tespit tamamen sembol çözümlemesiyle yapılır (bkz.
///      <see cref="CryptoAssetCatalog"/>); kaynak metninde algoritma adı aranmaz.
///   2. <b>Yapılandırma ve kullanım</b> (<see cref="CollectInstanceUsages"/>) —
///      birinci aşamada bir değişkene/alana bağlanmış örnekler üzerindeki
///      <c>Mode</c>/<c>Padding</c>/<c>KeySize</c> atamaları ve
///      <c>ComputeHash</c>/<c>CreateEncryptor</c> gibi çağrılar. Parametreler
///      buradan okunur, konumlar da varlığın kanıtına eklenir.
///
/// İkinci aşama birinciden sonra ve tüm dosyalar için çalışır: bir alan bir
/// dosyada oluşturulup başka bir dosyada yapılandırılabilir.
/// </summary>
public static class CryptoInventoryCollector
{
    /// <summary>
    /// Derlemedeki kriptografik varlıkları toplar.
    /// <paramref name="findings"/> yalnızca varlık-bulgu eşleştirmesi için okunur.
    /// </summary>
    public static CryptoInventory Collect(
        Compilation compilation,
        IReadOnlyList<SyntaxTree> trees,
        IReadOnlyCollection<Finding> findings,
        CancellationToken cancellationToken = default)
    {
        var pass = new InventoryPass(compilation, cancellationToken);
        pass.CollectIntroductions(trees);
        pass.CollectInstanceUsages(trees);
        return pass.Build(findings);
    }

    private sealed class InventoryPass
    {
        /// <summary>Simetrik şifreleyici/anahtar nesnelerinde parametre taşıyan özellikler.</summary>
        private const string ModeProperty = "Mode";
        private const string PaddingProperty = "Padding";
        private const string KeySizeProperty = "KeySize";

        /// <summary>Değer taşıyan ama parametre bildirmeyen, yine de kullanım sayılan özellikler.</summary>
        private static readonly string[] KeyMaterialProperties = { "Key", "IV", "Nonce" };

        private readonly Compilation _compilation;
        private readonly CancellationToken _cancellationToken;
        private readonly SemanticModelCache _models;
        private readonly ConstantValueResolver _constants;
        private readonly CryptoAssetCatalog _catalog;
        private readonly CryptoParameterReader _parameters;

        /// <summary>Bir değişkene/alana/özelliğe bağlanmış örnekler.</summary>
        private readonly Dictionary<ISymbol, AssetSighting> _instances = new(SymbolEqualityComparer.Default);

        /// <summary>
        /// Algoritmanın koda girdiği ifade düğümleri. Zincirleme kullanımda
        /// (<c>Aes.Create().EncryptEcb(...)</c>) alıcı bir sembol değil bir
        /// ifadedir; o durumda örnek buradan bulunur.
        /// </summary>
        private readonly Dictionary<SyntaxNode, AssetSighting> _bySyntax = new();

        /// <summary>Bir değişkene bağlanamayan görülmeler.</summary>
        private readonly List<AssetSighting> _anonymous = new();

        public InventoryPass(Compilation compilation, CancellationToken cancellationToken)
        {
            _compilation = compilation;
            _cancellationToken = cancellationToken;
            _models = new SemanticModelCache(compilation);
            _constants = new ConstantValueResolver(_models, cancellationToken);
            _catalog = CryptoAssetCatalog.For(compilation);
            _parameters = new CryptoParameterReader(compilation, _models, cancellationToken);
        }

        /// <summary>Birinci aşama: algoritmanın koda girdiği yerler.</summary>
        public void CollectIntroductions(IReadOnlyList<SyntaxTree> trees)
        {
            foreach (var tree in trees)
            {
                var model = _models.For(tree);
                if (model is null)
                {
                    continue;
                }

                foreach (var node in tree.GetRoot(_cancellationToken).DescendantNodes())
                {
                    _cancellationToken.ThrowIfCancellationRequested();

                    switch (node)
                    {
                        case ObjectCreationExpressionSyntax creation:
                            VisitCreation(model, creation, creation.Type);
                            break;

                        case ImplicitObjectCreationExpressionSyntax implicitCreation:
                            VisitCreation(model, implicitCreation, implicitCreation);
                            break;

                        case InvocationExpressionSyntax invocation:
                            VisitInvocation(model, invocation);
                            break;

                        case MemberAccessExpressionSyntax memberAccess:
                            VisitMemberAccess(model, memberAccess);
                            break;

                        case GenericNameSyntax genericName:
                            VisitTypeArguments(model, genericName);
                            break;
                    }
                }
            }
        }

        /// <summary>İkinci aşama: örnekler üzerindeki yapılandırma ve kullanım.</summary>
        public void CollectInstanceUsages(IReadOnlyList<SyntaxTree> trees)
        {
            foreach (var tree in trees)
            {
                var model = _models.For(tree);
                if (model is null)
                {
                    continue;
                }

                foreach (var node in tree.GetRoot(_cancellationToken).DescendantNodes())
                {
                    _cancellationToken.ThrowIfCancellationRequested();

                    switch (node)
                    {
                        case AssignmentExpressionSyntax { Left: MemberAccessExpressionSyntax target } assignment:
                            VisitPropertyAssignment(model, assignment, target);
                            break;

                        case InvocationExpressionSyntax invocation:
                            VisitInstanceCall(model, invocation);
                            break;
                    }
                }
            }
        }

        public CryptoInventory Build(IReadOnlyCollection<Finding> findings)
            => CryptoAssetFactory.Build(
                _instances.Values.Concat(_anonymous),
                findings,
                _compilation,
                _cancellationToken);

        /// <summary><c>new AesManaged { Mode = ... }</c>, <c>new HMACSHA256(key)</c>.</summary>
        private void VisitCreation(
            SemanticModel model,
            BaseObjectCreationExpressionSyntax creation,
            SyntaxNode reportNode)
        {
            var createdType = model.GetTypeInfo(creation, _cancellationToken).Type;
            var constructor = model.GetSymbolInfo(creation, _cancellationToken).Symbol as IMethodSymbol;

            if (_catalog.Lookup(createdType) is not { } info)
            {
                // Tip bir algoritma değil ama kurucu algoritmayı adıyla alıyor
                // olabilir: new HashAlgorithmName("MD5").
                if (constructor is not null)
                {
                    VisitSelectedNames(model, constructor, creation.ArgumentList, creation);
                }

                return;
            }

            var sighting = Register(model, info, creation, reportNode);

            if (constructor is not null)
            {
                ApplyArguments(sighting, constructor, creation.ArgumentList);
            }

            ApplyInitializer(model, sighting, creation.Initializer);
        }

        /// <summary><c>Aes.Create()</c>, <c>SHA256.HashData(..)</c>, <c>cert.GetRSAPrivateKey()</c>.</summary>
        private void VisitInvocation(SemanticModel model, InvocationExpressionSyntax invocation)
        {
            if (model.GetSymbolInfo(invocation, _cancellationToken).Symbol is not IMethodSymbol method)
            {
                return;
            }

            // Algoritma adıyla seçiliyorsa en kesin bilgi odur: HashAlgorithm.Create("MD5")
            // çağrısında dönüş tipi (HashAlgorithm) değil, ad (MD5) kaydedilir.
            if (VisitSelectedNames(model, method, invocation.ArgumentList, invocation))
            {
                return;
            }

            var info = method.IsStatic ? _catalog.Lookup(method.ContainingType) : null;

            // Dönüş tipi katalogda olan çerçeve çağrıları (sertifikadan anahtar alma
            // gibi). Yalnızca çerçeve metotları: hedef kodun kendi yardımcısı,
            // içindeki gerçek oluşturma satırında zaten görülür. Temsilci çağrısı da
            // oluşturma sayılmaz; algoritma, temsilcinin bağlandığı yerde seçilir.
            if (info is null
                && method.MethodKind != MethodKind.DelegateInvoke
                && CryptoTypeTable.IsFrameworkSymbol(method))
            {
                info = _catalog.Lookup(method.ReturnType);
            }

            if (info is null)
            {
                return;
            }

            var reportNode = (SyntaxNode?)ExpressionContext.SplitInvocation(invocation).Name ?? invocation;
            var sighting = Register(model, info, invocation, reportNode);

            ApplyArguments(sighting, method, invocation.ArgumentList);
            sighting.AddFunction(CryptoFunctionNames.Resolve(method.Name, info.Primitive));

            if (CryptoFunctionNames.ModeOfOneShot(method.Name) is { } oneShot)
            {
                sighting.SetMode(oneShot.Mode, oneShot.Name);
            }
        }

        /// <summary>
        /// <c>HashAlgorithmName.SHA256</c>, <c>cert.PrivateKey</c>,
        /// <c>Random.Shared</c> ve temsilci olarak geçen fabrikalar (<c>SHA1.Create</c>).
        /// </summary>
        private void VisitMemberAccess(SemanticModel model, MemberAccessExpressionSyntax memberAccess)
        {
            // Çağrının hedefiyse çağrı olarak ele alınır.
            if (memberAccess.Parent is InvocationExpressionSyntax invocation
                && invocation.Expression == memberAccess)
            {
                return;
            }

            var symbol = model.GetSymbolInfo(memberAccess, _cancellationToken).Symbol;
            if (symbol is null
                || ExpressionContext.IsNonConfiguringUse(ExpressionContext.WholeExpression(memberAccess.Name)))
            {
                return;
            }

            // Metot grubu: ["legacy"] = SHA1.Create, Register("ec", ECDsa.Create).
            if (symbol is IMethodSymbol methodGroup)
            {
                var groupInfo = methodGroup.IsStatic ? _catalog.Lookup(methodGroup.ContainingType) : null;

                if (groupInfo is null && CryptoTypeTable.IsFrameworkSymbol(methodGroup))
                {
                    groupInfo = _catalog.Lookup(methodGroup.ReturnType);
                }

                if (groupInfo is not null)
                {
                    Register(model, groupInfo, memberAccess, memberAccess.Name);
                }

                return;
            }

            if (symbol is not (IFieldSymbol or IPropertySymbol)
                || !CryptoTypeTable.IsFrameworkSymbol(symbol)
                || !(CryptoTypeTable.IsInCryptographyNamespace(symbol) || IsSystemRandomMember(symbol)))
            {
                return;
            }

            var memberType = symbol switch
            {
                IFieldSymbol field => field.Type,
                IPropertySymbol property => property.Type,
                _ => null,
            };

            // Doğrudan bir algoritma nesnesi veren üyeler: cert.PrivateKey, Random.Shared.
            // Üyenin kendisi "örnek" olarak kaydedilir, böylece üzerindeki çağrılar
            // (Random.Shared.Next()) bu varlığa bağlanır.
            if (_catalog.Lookup(memberType) is { } typeInfo)
            {
                Register(model, typeInfo, memberAccess, memberAccess.Name, ownerFallback: symbol);
                return;
            }

            // Üyenin adı algoritmayı belirtiyor: HashAlgorithmName.SHA256, CngAlgorithm.Sha256.
            if (_catalog.LookupName(symbol.Name) is { } namedInfo)
            {
                Register(model, namedInfo, memberAccess, memberAccess.Name);
            }
        }

        /// <summary><c>Sign&lt;HMACSHA256&gt;(data)</c>: algoritma tip argümanıyla seçiliyor.</summary>
        private void VisitTypeArguments(SemanticModel model, GenericNameSyntax genericName)
        {
            var selectsAlgorithm =
                model.GetSymbolInfo(genericName, _cancellationToken).Symbol is IMethodSymbol
                || genericName.Parent is ObjectCreationExpressionSyntax
                || genericName.Parent is QualifiedNameSyntax { Parent: ObjectCreationExpressionSyntax };

            if (!selectsAlgorithm
                || ExpressionContext.IsNonConfiguringUse(ExpressionContext.WholeExpression(genericName)))
            {
                return;
            }

            foreach (var argument in genericName.TypeArgumentList.Arguments)
            {
                var type = model.GetTypeInfo(argument, _cancellationToken).Type;

                if (_catalog.Lookup(type) is { } info)
                {
                    Register(model, info, argument, argument);
                }
            }
        }

        /// <summary>
        /// Çağrının argümanlarında algoritma adı varsa kaydeder.
        /// Döndürülen değer: en az bir ad kaydedildi mi?
        /// </summary>
        private bool VisitSelectedNames(
            SemanticModel model,
            IMethodSymbol method,
            BaseArgumentListSyntax? argumentList,
            ExpressionSyntax ownerExpression)
        {
            var registered = false;

            foreach (var (name, node) in _parameters.ReadSelectedAlgorithmNames(method, argumentList))
            {
                if (_catalog.LookupName(name) is not { } info)
                {
                    continue;
                }

                var sighting = Register(model, info, ownerExpression, node);
                sighting.AddFunction(CryptoFunctionNames.Resolve(method.Name, info.Primitive));
                registered = true;
            }

            return registered;
        }

        /// <summary><c>aes.Mode = CipherMode.ECB;</c>, <c>rsa.KeySize = 2048;</c>.</summary>
        private void VisitPropertyAssignment(
            SemanticModel model,
            AssignmentExpressionSyntax assignment,
            MemberAccessExpressionSyntax target)
        {
            var property = target.Name.Identifier.ValueText;

            if (ResolveInstance(model, target.Expression) is not { } sighting)
            {
                // Nesne bu derlemede oluşturulmuyor olabilir (ör. metot parametresi
                // olarak geliyor). Yapılandırma yine de bir kullanımdır: algoritma
                // burada bu parametrelerle çalıştırılıyor.
                if (IntroduceFromUsage(model, target, property) is not { } introduced)
                {
                    return;
                }

                sighting = introduced;
            }

            switch (property)
            {
                case ModeProperty when _parameters.ReadCipherMode(assignment.Right) is { } mode:
                    sighting.SetMode(mode.Mode, mode.Name);
                    AddValueSource(sighting, assignment.Right, mode.Source);
                    break;

                case PaddingProperty when _parameters.ReadBlockPadding(assignment.Right) is { } padding:
                    sighting.SetPadding(padding.Padding, padding.Name);
                    AddValueSource(sighting, assignment.Right, padding.Source);
                    break;

                case KeySizeProperty:
                    sighting.SetKeySize(_constants.ResolveInt32(assignment.Right));
                    break;

                default:
                    // Parametre taşımayan ama anahtar malzemesi veren atamalar
                    // (aes.Key = ...) yine de bir kullanım konumudur: gömülü
                    // anahtar bulgusu bu satır üzerinden varlığa bağlanır.
                    if (!KeyMaterialProperties.Contains(property, StringComparer.Ordinal))
                    {
                        return;
                    }

                    break;
            }

            sighting.AddOccurrence(Occurrence(model, target.Name, OccurrenceKind.Configuration));
        }

        /// <summary><c>md5.ComputeHash(data)</c>, <c>aes.EncryptEcb(..)</c>, <c>Random.Shared.Next()</c>.</summary>
        private void VisitInstanceCall(SemanticModel model, InvocationExpressionSyntax invocation)
        {
            var (nameSyntax, receiver) = ExpressionContext.SplitInvocation(invocation);
            if (nameSyntax is null || receiver is null)
            {
                return;
            }

            if (model.GetSymbolInfo(invocation, _cancellationToken).Symbol is not IMethodSymbol method
                || !CryptoTypeTable.IsFrameworkSymbol(method))
            {
                return;
            }

            var oneShot = CryptoFunctionNames.ModeOfOneShot(method.Name);

            if (ResolveInstance(model, receiver) is not { } sighting)
            {
                // Tek seferlik çağrı modu adında taşır (EncryptEcb): nesne burada
                // oluşturulmasa da algoritma bu modla çalıştırılıyor.
                if (oneShot is null || IntroduceFromUsage(model, receiver) is not { } introduced)
                {
                    return;
                }

                sighting = introduced;
            }

            var function = CryptoFunctionNames.Resolve(method.Name, sighting.Info.Primitive);
            var arguments = _parameters.ReadArguments(method, invocation.ArgumentList);
            var carriesParameters = arguments != default;

            if (function is null && oneShot is null && !carriesParameters)
            {
                // Dispose, Clear, ToString gibi kriptografik olmayan çağrılar.
                return;
            }

            sighting.AddFunction(function);

            if (oneShot is { } mode)
            {
                sighting.SetMode(mode.Mode, mode.Name);
            }

            Apply(sighting, arguments);
            sighting.AddOccurrence(Occurrence(model, nameSyntax, OccurrenceKind.Use));
        }

        /// <summary>
        /// Yapılandırılan ya da tek seferlik çağrıyla çalıştırılan ama bu
        /// derlemede oluşturulmayan nesneler için varlık açar: algoritma
        /// alıcının <em>tipinden</em> belirlenir. Yalnızca gerçekten parametre
        /// taşıyan üyeler için çağrılır, böylece kriptografi tipindeki her
        /// parametre varlık üretmez.
        /// </summary>
        private AssetSighting? IntroduceFromUsage(
            SemanticModel model,
            MemberAccessExpressionSyntax target,
            string property)
        {
            var isParameterCarrier = property is ModeProperty or PaddingProperty or KeySizeProperty
                || KeyMaterialProperties.Contains(property, StringComparer.Ordinal);

            if (!isParameterCarrier)
            {
                return null;
            }

            // Üye gerçekten bir çerçeve kriptografi üyesi mi? (Hedef kodun kendi
            // "Mode" özelliği varlık üretmemeli.)
            if (model.GetSymbolInfo(target, _cancellationToken).Symbol is not IPropertySymbol member
                || !CryptoTypeTable.IsFrameworkSymbol(member)
                || !CryptoTypeTable.IsInCryptographyNamespace(member))
            {
                return null;
            }

            return IntroduceFromUsage(model, target.Expression);
        }

        private AssetSighting? IntroduceFromUsage(SemanticModel model, ExpressionSyntax receiver)
        {
            var receiverType = model.GetTypeInfo(receiver, _cancellationToken).Type;

            if (_catalog.Lookup(receiverType) is not { } info)
            {
                return null;
            }

            var sighting = new AssetSighting(info);
            var owner = model.GetSymbolInfo(receiver, _cancellationToken).Symbol;

            if (owner is not null && !_instances.ContainsKey(owner))
            {
                _instances[owner] = sighting;
            }
            else
            {
                _anonymous.Add(sighting);
            }

            return sighting;
        }

        /// <summary>
        /// Görülmeyi kaydeder. İfade bir değişkene/alana atanıyorsa o sembole
        /// bağlanır; böylece ikinci aşamada aynı nesnenin yapılandırması ve
        /// kullanımı aynı varlığa eklenir.
        /// </summary>
        private AssetSighting Register(
            SemanticModel model,
            CryptoAlgorithmInfo info,
            ExpressionSyntax valueExpression,
            SyntaxNode reportNode,
            ISymbol? ownerFallback = null)
        {
            var owner = OwnerSymbol(model, valueExpression) ?? ownerFallback;
            AssetSighting sighting;

            if (owner is not null && _instances.TryGetValue(owner, out var existing) && existing.Info == info)
            {
                sighting = existing;
            }
            else
            {
                sighting = new AssetSighting(info);

                if (owner is not null && !_instances.ContainsKey(owner))
                {
                    _instances[owner] = sighting;
                }
                else
                {
                    _anonymous.Add(sighting);
                }
            }

            _bySyntax[valueExpression] = sighting;
            sighting.AddOccurrence(Occurrence(model, reportNode, OccurrenceKind.Introduction));
            return sighting;
        }

        /// <summary>
        /// İfadenin değerini tutan sembol: <c>var aes = ...</c>, <c>_aes = ...</c>,
        /// <c>private Aes Cipher { get; } = ...</c>. Yoksa null (adsız kullanım).
        /// </summary>
        private ISymbol? OwnerSymbol(SemanticModel model, ExpressionSyntax expression)
        {
            SyntaxNode node = expression;

            while (node.Parent is ParenthesizedExpressionSyntax or CastExpressionSyntax)
            {
                node = node.Parent;
            }

            return node.Parent switch
            {
                EqualsValueClauseSyntax { Parent: VariableDeclaratorSyntax declarator }
                    => model.GetDeclaredSymbol(declarator, _cancellationToken),

                EqualsValueClauseSyntax { Parent: PropertyDeclarationSyntax property }
                    => model.GetDeclaredSymbol(property, _cancellationToken),

                ArrowExpressionClauseSyntax { Parent: PropertyDeclarationSyntax property }
                    => model.GetDeclaredSymbol(property, _cancellationToken),

                AssignmentExpressionSyntax assignment when assignment.Right == node
                    => model.GetSymbolInfo(assignment.Left, _cancellationToken).Symbol,

                _ => null,
            };
        }

        /// <summary>
        /// Çağrı/atama alıcısının hangi örneğe karşılık geldiğini bulur:
        /// önce zincirleme ifadeler (<c>Aes.Create().EncryptEcb(..)</c>),
        /// sonra semboller (<c>_aes</c>, <c>this.Cipher</c>, <c>Random.Shared</c>).
        /// </summary>
        private AssetSighting? ResolveInstance(SemanticModel model, ExpressionSyntax receiver)
        {
            var unwrapped = ExpressionContext.Unwrap(receiver);

            if (_bySyntax.TryGetValue(unwrapped, out var bySyntax))
            {
                return bySyntax;
            }

            var symbol = model.GetSymbolInfo(unwrapped, _cancellationToken).Symbol;
            return symbol is not null && _instances.TryGetValue(symbol, out var bySymbol) ? bySymbol : null;
        }

        /// <summary><c>new AesManaged { Mode = CipherMode.ECB, KeySize = 128 }</c>.</summary>
        private void ApplyInitializer(
            SemanticModel model,
            AssetSighting sighting,
            InitializerExpressionSyntax? initializer)
        {
            if (initializer is null)
            {
                return;
            }

            foreach (var expression in initializer.Expressions)
            {
                if (expression is not AssignmentExpressionSyntax
                    {
                        Left: IdentifierNameSyntax property,
                    } assignment)
                {
                    continue;
                }

                switch (property.Identifier.ValueText)
                {
                    case ModeProperty when _parameters.ReadCipherMode(assignment.Right) is { } mode:
                        sighting.SetMode(mode.Mode, mode.Name);
                        sighting.AddOccurrence(Occurrence(model, property, OccurrenceKind.Configuration));
                        AddValueSource(sighting, assignment.Right, mode.Source);
                        break;

                    case PaddingProperty when _parameters.ReadBlockPadding(assignment.Right) is { } padding:
                        sighting.SetPadding(padding.Padding, padding.Name);
                        sighting.AddOccurrence(Occurrence(model, property, OccurrenceKind.Configuration));
                        AddValueSource(sighting, assignment.Right, padding.Source);
                        break;

                    case KeySizeProperty:
                        sighting.SetKeySize(_constants.ResolveInt32(assignment.Right));
                        sighting.AddOccurrence(Occurrence(model, property, OccurrenceKind.Configuration));
                        break;
                }
            }
        }

        /// <summary>
        /// Parametre değeri başka bir yerde yazılmışsa (<c>aes.Mode = LegacyMode;</c>)
        /// asıl bildirim satırını da yapılandırma konumu olarak ekler. Değeri
        /// bildiren satırdaki kural bulgusu (CRY002 ECB'yi orada bildirir) böylece
        /// varlığa bağlanır.
        /// </summary>
        private void AddValueSource(AssetSighting sighting, ExpressionSyntax written, ExpressionSyntax source)
        {
            if (ReferenceEquals(source, written))
            {
                return;
            }

            var model = _models.For(source.SyntaxTree);
            if (model is not null)
            {
                sighting.AddOccurrence(Occurrence(model, source, OccurrenceKind.Configuration));
            }
        }

        private void ApplyArguments(
            AssetSighting sighting,
            IMethodSymbol method,
            BaseArgumentListSyntax? argumentList)
            => Apply(sighting, _parameters.ReadArguments(method, argumentList));

        private static void Apply(AssetSighting sighting, CryptoParameterReader.ArgumentParameters parameters)
        {
            sighting.SetKeySize(parameters.KeySizeBits);
            sighting.SetIterations(parameters.Iterations);
            sighting.SetCurve(parameters.Curve);

            if (parameters.Padding is { } padding && parameters.PaddingName is { } paddingName)
            {
                sighting.SetPadding(padding, paddingName);
            }
        }

        /// <summary>Üye <c>System.Random</c> üzerinde mi? (<c>Random.Shared</c>)</summary>
        private static bool IsSystemRandomMember(ISymbol symbol)
            => symbol.ContainingType?.ToDisplayString() == "System.Random";

        private CryptoAssetOccurrence Occurrence(SemanticModel model, SyntaxNode node, OccurrenceKind kind)
        {
            var location = node.GetLocation();
            var position = location.GetLineSpan().StartLinePosition;

            return new CryptoAssetOccurrence(
                node.SyntaxTree.FilePath,
                position.Line + 1,
                position.Character + 1,
                location.SourceSpan.Start,
                EnclosingSymbolName(model, node),
                kind);
        }

        /// <summary>Konumu çevreleyen üyenin okunabilir adı, ör. "VaultService.Encrypt".</summary>
        private string? EnclosingSymbolName(SemanticModel model, SyntaxNode node)
        {
            var symbol = model.GetEnclosingSymbol(node.SpanStart, _cancellationToken);

            // Lambda ve yerel fonksiyonlar adlandırılmış üyeye kadar yukarı çıkılır.
            while (symbol is IMethodSymbol { MethodKind: MethodKind.LambdaMethod or MethodKind.LocalFunction }
                   or IMethodSymbol { MethodKind: MethodKind.AnonymousFunction })
            {
                symbol = symbol.ContainingSymbol;
            }

            if (symbol is null or INamespaceSymbol)
            {
                return null;
            }

            if (symbol is INamedTypeSymbol type)
            {
                return type.Name;
            }

            // Kurucular ".ctor" adını taşır.
            var name = symbol.Name.TrimStart('.');
            if (name.Length == 0)
            {
                return symbol.ContainingType?.Name;
            }

            return symbol.ContainingType is { } containingType ? $"{containingType.Name}.{name}" : name;
        }
    }
}
