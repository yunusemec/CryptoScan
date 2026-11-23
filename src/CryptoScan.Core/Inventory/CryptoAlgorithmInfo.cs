using CryptoScan.Core.Model;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Bir algoritma ailesinin envanter bilgisi: katalogdaki sabit veriler.
/// Anahtar boyu, mod gibi koddan okunan parametreler buraya değil
/// <see cref="CryptoAsset"/>'e yazılır.
/// </summary>
public sealed record CryptoAlgorithmInfo
{
    /// <summary>Parametresiz aile adı, ör. "AES", "SHA-256", "HMAC-SHA256".</summary>
    public required string Family { get; init; }

    public required CryptoPrimitive Primitive { get; init; }

    public required QuantumStatus QuantumStatus { get; init; }

    /// <summary>Tipin sabitlediği anahtar boyu (DES 56, TripleDES 168).</summary>
    public int? FixedKeySizeBits { get; init; }

    /// <summary>Tipin sabitlediği mod (<c>AesGcm</c> → GCM).</summary>
    public CryptoMode? FixedMode { get; init; }

    /// <summary>Tipin sabitlediği dolgu (AEAD şemalarında dolgu yoktur).</summary>
    public CryptoPadding? FixedPadding { get; init; }

    /// <summary>Parametreden bağımsız klasik güvenlik düzeyi (bit).</summary>
    public int? ClassicalSecurityLevel { get; init; }

    /// <summary>Parametreden bağımsız NIST kuantum güvenlik kategorisi.</summary>
    public int? NistQuantumSecurityLevel { get; init; }

    /// <summary>Güvenlik düzeyi anahtar boyuna/eğriye bağlıysa hangi ölçek kullanılır.</summary>
    public SecurityLevelScale Scale { get; init; } = SecurityLevelScale.Fixed;

    /// <summary>Ad, anahtar boyunu içersin mi? ("AES-256" evet, "HMAC-SHA256" hayır.)</summary>
    public bool KeySizeInName { get; init; }

    public string? Oid { get; init; }

    /// <summary>
    /// OID anahtar boyu ve moda göre değişiyorsa (AES) tablo yerine
    /// <see cref="CryptoAssetCatalog.AesOid"/> kullanılır.
    /// </summary>
    public bool AesParameterizedOid { get; init; }

    public string? Description { get; init; }
}

/// <summary>Klasik güvenlik düzeyinin kodda bulunan parametreden nasıl hesaplandığı.</summary>
public enum SecurityLevelScale
{
    /// <summary>Düzey sabit (<see cref="CryptoAlgorithmInfo.ClassicalSecurityLevel"/>).</summary>
    Fixed,

    /// <summary>Simetrik: düzey = anahtar boyu. NIST kategorisi 128→1, 192→3, 256→5.</summary>
    SymmetricKeySize,

    /// <summary>RSA/DSA: düzey, modül boyundan (NIST SP 800-57) okunur.</summary>
    IntegerFactorization,

    /// <summary>Eliptik eğri: düzey = eğri boyu / 2.</summary>
    EllipticCurve,
}
