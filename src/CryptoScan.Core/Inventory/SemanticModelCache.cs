using Microsoft.CodeAnalysis;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Derlemedeki ağaç başına semantic model'i bir kez üretip saklar. Envanter
/// geçişi bir ifadenin kaynağını başka dosyalarda da izleyebildiği için
/// (alan bir dosyada bildirilip başka bir dosyada atanabilir) modellere
/// ağaçtan erişmek gerekir.
/// </summary>
internal sealed class SemanticModelCache
{
    private readonly Compilation _compilation;
    private readonly Dictionary<SyntaxTree, SemanticModel> _models = new();

    public SemanticModelCache(Compilation compilation) => _compilation = compilation;

    /// <summary>Ağacın semantic model'i; ağaç bu derlemede değilse null.</summary>
    public SemanticModel? For(SyntaxTree tree)
    {
        if (_models.TryGetValue(tree, out var cached))
        {
            return cached;
        }

        if (!_compilation.ContainsSyntaxTree(tree))
        {
            return null;
        }

        var model = _compilation.GetSemanticModel(tree);
        _models[tree] = model;
        return model;
    }
}
