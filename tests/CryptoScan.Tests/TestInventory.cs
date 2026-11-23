using CryptoScan.Core.Model;
using CryptoScan.Core.Scanning;

namespace CryptoScan.Tests;

/// <summary>
/// Envanter testleri için bellek içi tarama yardımcıları. Corpus dosyaları
/// burada kullanılmaz: corpus yalnızca ölçüm içindir.
/// </summary>
internal static class TestInventory
{
    public const string DefaultPath = "Test.cs";

    /// <summary>Envanter geçişi açık bir tarama çalıştırır.</summary>
    public static ScanResult Scan(params (string Path, string Source)[] files)
        => new CryptoScanner().ScanSources(
            files.Select(file => new SourceFile(file.Path, file.Source)).ToArray(),
            new ScanRequest { RootPath = ".", CollectInventory = true });

    public static CryptoInventory Of(string source, string path = DefaultPath)
        => Scan((path, source)).Inventory;

    /// <summary>Verilen adlı tek varlığı döndürür; yoksa anlaşılır bir hata verir.</summary>
    public static CryptoAsset Asset(string name, string source, string path = DefaultPath)
        => Asset(Of(source, path), name);

    public static CryptoAsset Asset(CryptoInventory inventory, string name)
    {
        var matches = inventory.Assets.Where(asset => asset.Name == name).ToArray();

        Assert.True(
            matches.Length == 1,
            $"\"{name}\" adli tek varlik bekleniyordu, bulunan: "
            + (inventory.Assets.IsEmpty
                ? "(envanter bos)"
                : string.Join(", ", inventory.Assets.Select(asset => asset.Name))));

        return matches[0];
    }

    /// <summary>Envanterdeki varlık adları (sırayla).</summary>
    public static string[] Names(CryptoInventory inventory)
        => inventory.Assets.Select(asset => asset.Name).ToArray();
}
