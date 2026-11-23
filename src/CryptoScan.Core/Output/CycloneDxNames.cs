using CryptoScan.Core.Model;

namespace CryptoScan.Core.Output;

/// <summary>
/// Model numaralandırmalarının CycloneDX 1.6 şemasındaki karşılıkları.
/// Şema bu değerleri <c>enum</c> olarak kısıtladığı için buradaki metinler
/// birebir doğru olmalı; hepsi <c>bom-1.6.schema.json</c>'dan alınmıştır.
/// </summary>
public static class CycloneDxNames
{
    public static string AssetType(CryptoAssetType type) => type switch
    {
        CryptoAssetType.Algorithm => "algorithm",
        CryptoAssetType.Certificate => "certificate",
        CryptoAssetType.Protocol => "protocol",
        _ => "related-crypto-material",
    };

    /// <summary>İlkel; bilinmiyorsa şemanın "unknown" değeri yazılır.</summary>
    public static string Primitive(CryptoPrimitive primitive) => primitive switch
    {
        CryptoPrimitive.Drbg => "drbg",
        CryptoPrimitive.Mac => "mac",
        CryptoPrimitive.BlockCipher => "block-cipher",
        CryptoPrimitive.StreamCipher => "stream-cipher",
        CryptoPrimitive.Signature => "signature",
        CryptoPrimitive.Hash => "hash",
        CryptoPrimitive.Pke => "pke",
        CryptoPrimitive.Xof => "xof",
        CryptoPrimitive.Kdf => "kdf",
        CryptoPrimitive.KeyAgree => "key-agree",
        CryptoPrimitive.Kem => "kem",
        CryptoPrimitive.Ae => "ae",
        CryptoPrimitive.Combiner => "combiner",
        CryptoPrimitive.Other => "other",
        _ => "unknown",
    };

    public static string Mode(CryptoMode mode) => mode switch
    {
        CryptoMode.Cbc => "cbc",
        CryptoMode.Ecb => "ecb",
        CryptoMode.Ccm => "ccm",
        CryptoMode.Gcm => "gcm",
        CryptoMode.Cfb => "cfb",
        CryptoMode.Ofb => "ofb",
        CryptoMode.Ctr => "ctr",
        _ => "other",
    };

    public static string Padding(CryptoPadding padding) => padding switch
    {
        CryptoPadding.Pkcs5 => "pkcs5",
        CryptoPadding.Pkcs7 => "pkcs7",
        CryptoPadding.Pkcs1V15 => "pkcs1v15",
        CryptoPadding.Oaep => "oaep",
        CryptoPadding.Raw => "raw",
        _ => "other",
    };

    public static string Function(CryptoFunction function) => function switch
    {
        CryptoFunction.Generate => "generate",
        CryptoFunction.Keygen => "keygen",
        CryptoFunction.Encrypt => "encrypt",
        CryptoFunction.Decrypt => "decrypt",
        CryptoFunction.Digest => "digest",
        CryptoFunction.Tag => "tag",
        CryptoFunction.Keyderive => "keyderive",
        CryptoFunction.Sign => "sign",
        CryptoFunction.Verify => "verify",
        CryptoFunction.Encapsulate => "encapsulate",
        CryptoFunction.Decapsulate => "decapsulate",
        _ => "other",
    };

    public static string MaterialType(RelatedCryptoMaterialType type) => type switch
    {
        RelatedCryptoMaterialType.PrivateKey => "private-key",
        RelatedCryptoMaterialType.PublicKey => "public-key",
        RelatedCryptoMaterialType.SecretKey => "secret-key",
        RelatedCryptoMaterialType.Key => "key",
        RelatedCryptoMaterialType.InitializationVector => "initialization-vector",
        RelatedCryptoMaterialType.Nonce => "nonce",
        RelatedCryptoMaterialType.Salt => "salt",
        RelatedCryptoMaterialType.Seed => "seed",
        RelatedCryptoMaterialType.Password => "password",
        RelatedCryptoMaterialType.Credential => "credential",
        RelatedCryptoMaterialType.Token => "token",
        RelatedCryptoMaterialType.Other => "other",
        _ => "unknown",
    };

    /// <summary>
    /// Kuantum durumunun makine okunur değeri. CycloneDX'te böyle bir alan
    /// olmadığı için <c>cryptoscan:quantumStatus</c> özelliğinde ve etikette
    /// kullanılır.
    /// </summary>
    public static string QuantumStatus(QuantumStatus status) => status switch
    {
        Model.QuantumStatus.QuantumResistant => "quantum-resistant",
        Model.QuantumStatus.QuantumVulnerable => "quantum-vulnerable",
        Model.QuantumStatus.ClassicallyWeak => "classically-weak",
        _ => "unknown",
    };

    /// <summary>Kuantum durumunun Türkçe karşılığı (rapor ve CLI özeti için).</summary>
    public static string QuantumStatusLabel(QuantumStatus status) => status switch
    {
        Model.QuantumStatus.QuantumResistant => "kuantuma dayanıklı",
        Model.QuantumStatus.QuantumVulnerable => "kuantuma dayanıksız",
        Model.QuantumStatus.ClassicallyWeak => "klasik olarak zayıf",
        _ => "belirlenemedi",
    };

    public static string Severity(Severity severity) => severity switch
    {
        Model.Severity.Critical => "critical",
        Model.Severity.High => "high",
        Model.Severity.Medium => "medium",
        Model.Severity.Low => "low",
        _ => "info",
    };
}
