using CryptoScan.Core.Model;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Envanter geçişi sırasında biriktirilen tek bir kriptografi örneği: hangi
/// algoritma, koddan okunabilen parametreleri ve görüldüğü yerler. Geçiş
/// bittiğinde aynı kimliğe sahip görülmeler tek bir
/// <see cref="CryptoAsset"/>'te birleştirilir.
///
/// Çelişen parametrelerde (aynı nesneye iki kez mod atanması gibi) <em>zayıf
/// olan</em> değer saklanır: envanterin amacı en kötü durumu görünür kılmak.
/// </summary>
internal sealed class AssetSighting
{
    private readonly HashSet<CryptoFunction> _functions = new();
    private readonly Dictionary<(string File, int Line, int Column), CryptoAssetOccurrence> _occurrences = new();

    public AssetSighting(CryptoAlgorithmInfo info)
    {
        Info = info;
        Mode = info.FixedMode;
        ModeName = info.FixedMode is null ? null : ModeLabel(info.FixedMode.Value);
        Padding = info.FixedPadding;
        KeySizeBits = info.FixedKeySizeBits;
    }

    public CryptoAlgorithmInfo Info { get; }

    public CryptoMode? Mode { get; private set; }

    public string? ModeName { get; private set; }

    public CryptoPadding? Padding { get; private set; }

    public string? PaddingName { get; private set; }

    public int? KeySizeBits { get; private set; }

    public string? Curve { get; private set; }

    public int? Iterations { get; private set; }

    public IReadOnlyCollection<CryptoFunction> Functions => _functions;

    public IReadOnlyCollection<CryptoAssetOccurrence> Occurrences => _occurrences.Values;

    /// <summary>
    /// Modu kaydeder. Çelişki varsa ECB kazanır: güvensiz mod, envanterde
    /// güvenli modun arkasında kaybolmamalı.
    /// </summary>
    public void SetMode(CryptoMode mode, string name)
    {
        if (Mode is not null && Mode != mode && Mode == CryptoMode.Ecb)
        {
            return;
        }

        Mode = mode;
        ModeName = name;
    }

    /// <summary>Dolguyu kaydeder; ilk okunan değer korunur.</summary>
    public void SetPadding(CryptoPadding padding, string name)
    {
        if (PaddingName is not null)
        {
            return;
        }

        Padding = padding;
        PaddingName = name;
    }

    /// <summary>Anahtar boyunu kaydeder; çelişki varsa küçük (zayıf) olan kalır.</summary>
    public void SetKeySize(int? keySizeBits)
    {
        if (keySizeBits is not { } size || size <= 0)
        {
            return;
        }

        KeySizeBits = KeySizeBits is { } existing ? Math.Min(existing, size) : size;
    }

    public void SetCurve(string? curve)
    {
        if (!string.IsNullOrEmpty(curve))
        {
            Curve ??= curve;
        }
    }

    /// <summary>Yineleme sayısını kaydeder; çelişki varsa küçük (zayıf) olan kalır.</summary>
    public void SetIterations(int? iterations)
    {
        if (iterations is not { } value || value <= 0)
        {
            return;
        }

        Iterations = Iterations is { } existing ? Math.Min(existing, value) : value;
    }

    public void AddFunction(CryptoFunction? function)
    {
        if (function is { } value)
        {
            _functions.Add(value);
        }
    }

    /// <summary>
    /// Konumu ekler. Aynı konum birden çok yoldan görülürse en bilgilendirici
    /// ilişki (tanıtım &gt; yapılandırma &gt; kullanım) saklanır.
    /// </summary>
    public void AddOccurrence(CryptoAssetOccurrence occurrence)
    {
        var key = (occurrence.File, occurrence.Line, occurrence.Column);

        if (!_occurrences.TryGetValue(key, out var existing) || occurrence.Kind < existing.Kind)
        {
            _occurrences[key] = occurrence;
        }
    }

    private static string ModeLabel(CryptoMode mode) => mode switch
    {
        CryptoMode.Cbc => "CBC",
        CryptoMode.Ecb => "ECB",
        CryptoMode.Ccm => "CCM",
        CryptoMode.Gcm => "GCM",
        CryptoMode.Cfb => "CFB",
        CryptoMode.Ofb => "OFB",
        CryptoMode.Ctr => "CTR",
        _ => "other",
    };
}
