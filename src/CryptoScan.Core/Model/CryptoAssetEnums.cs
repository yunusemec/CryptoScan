namespace CryptoScan.Core.Model;

/// <summary>
/// Kriptografik varlığın türü. CycloneDX 1.6'daki
/// <c>cryptoProperties.assetType</c> değerleriyle birebir örtüşür.
/// </summary>
public enum CryptoAssetType
{
    /// <summary>Algoritma (AES, SHA-256, RSA...).</summary>
    Algorithm,

    /// <summary>Sertifika. (Bu sürümde üretilmiyor; bkz. docs/M3-cbom.md)</summary>
    Certificate,

    /// <summary>Protokol (TLS, SSH...). (Bu sürümde üretilmiyor.)</summary>
    Protocol,

    /// <summary>Anahtar, IV, salt, token gibi anahtar malzemesi.</summary>
    RelatedCryptoMaterial,
}

/// <summary>
/// Algoritmanın kriptografik ilkeli (primitive). CycloneDX 1.6
/// <c>algorithmProperties.primitive</c> değer kümesidir.
/// </summary>
public enum CryptoPrimitive
{
    /// <summary>Bilinmiyor (ör. algoritma çalışma anında bir değişkenden seçiliyor).</summary>
    Unknown,

    /// <summary>Belirlenimci rastgele bit üreteci.</summary>
    Drbg,

    /// <summary>Mesaj doğrulama kodu (HMAC, CMAC, KMAC).</summary>
    Mac,

    /// <summary>Blok şifreleyici (AES, DES, TripleDES, RC2).</summary>
    BlockCipher,

    /// <summary>Akış şifreleyici.</summary>
    StreamCipher,

    /// <summary>İmza şeması (ECDSA, DSA, ML-DSA).</summary>
    Signature,

    /// <summary>Özet (hash) fonksiyonu.</summary>
    Hash,

    /// <summary>Açık anahtarlı şifreleme (RSA).</summary>
    Pke,

    /// <summary>Genişletilebilir çıktı fonksiyonu (SHAKE).</summary>
    Xof,

    /// <summary>Anahtar türetme fonksiyonu (PBKDF2, HKDF).</summary>
    Kdf,

    /// <summary>Anahtar anlaşması (ECDH).</summary>
    KeyAgree,

    /// <summary>Anahtar kapsülleme mekanizması (ML-KEM).</summary>
    Kem,

    /// <summary>Kimliği doğrulanmış şifreleme (AES-GCM, ChaCha20-Poly1305).</summary>
    Ae,

    /// <summary>Birden çok algoritmanın birleşimi.</summary>
    Combiner,

    /// <summary>Yukarıdakilerin dışında.</summary>
    Other,
}

/// <summary>
/// Varlığın kuantum sonrası durumu. CycloneDX'te böyle bir alan yok; bu bilgi
/// çıktıda <c>cryptoscan:quantumStatus</c> özelliği ve etiket (tag) olarak,
/// ayrıca tanımlı olduğu yerde <c>nistQuantumSecurityLevel</c> ile verilir.
/// </summary>
public enum QuantumStatus
{
    /// <summary>Sınıflandırılamadı (algoritma koddan belirlenemiyor).</summary>
    Unknown,

    /// <summary>
    /// Kuantuma dayanıklı: bugün bilinen kuantum saldırıları pratik bir kırılma
    /// vermiyor (AES, SHA-256+, HMAC-SHA256+, PBKDF2, CSPRNG, ML-KEM/ML-DSA).
    /// </summary>
    QuantumResistant,

    /// <summary>
    /// Kuantuma dayanıksız: Shor algoritmasıyla kırılan asimetrik aileler
    /// (RSA, DSA, ECDSA, ECDH).
    /// </summary>
    QuantumVulnerable,

    /// <summary>
    /// Klasik olarak zayıf: kuantum beklenmeden, bugünün bilgisayarlarıyla
    /// zayıf sayılan algoritma ve yapılandırmalar (MD5, SHA-1, DES, TripleDES,
    /// RC2, ECB modu, <c>System.Random</c>).
    /// </summary>
    ClassicallyWeak,
}

/// <summary>
/// Varlığın kodda hangi işlem için kullanıldığı. CycloneDX 1.6
/// <c>algorithmProperties.cryptoFunctions</c> değer kümesidir.
/// </summary>
public enum CryptoFunction
{
    Generate,
    Keygen,
    Encrypt,
    Decrypt,
    Digest,
    Tag,
    Keyderive,
    Sign,
    Verify,
    Encapsulate,
    Decapsulate,
    Other,
}

/// <summary>
/// Şifreleme modu. CycloneDX 1.6 <c>algorithmProperties.mode</c> değer
/// kümesidir; .NET'in <c>CipherMode.CTS</c> gibi karşılığı olmayan değerleri
/// <see cref="Other"/> olur.
/// </summary>
public enum CryptoMode
{
    Cbc,
    Ecb,
    Ccm,
    Gcm,
    Cfb,
    Ofb,
    Ctr,
    Other,
}

/// <summary>
/// Dolgu (padding) biçimi. CycloneDX 1.6 <c>algorithmProperties.padding</c>
/// değer kümesidir.
/// </summary>
public enum CryptoPadding
{
    Pkcs5,
    Pkcs7,
    Pkcs1V15,
    Oaep,

    /// <summary>Dolgu yok (<c>PaddingMode.None</c>, AEAD şemaları).</summary>
    Raw,

    Other,
}

/// <summary>
/// Anahtar malzemesinin türü. CycloneDX 1.6
/// <c>relatedCryptoMaterialProperties.type</c> değer kümesinin bu araçta
/// üretilen alt kümesidir.
/// </summary>
public enum RelatedCryptoMaterialType
{
    Unknown,
    PrivateKey,
    PublicKey,
    SecretKey,
    Key,
    InitializationVector,
    Nonce,
    Salt,
    Seed,
    Password,
    Credential,
    Token,
    Other,
}
