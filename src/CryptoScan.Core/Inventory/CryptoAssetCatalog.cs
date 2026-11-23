using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using CryptoScan.Core.Model;
using CryptoScan.Core.Rules.Analysis;
using Microsoft.CodeAnalysis;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Envanterin algoritma sözlüğü: .NET kriptografi tiplerini ve algoritma
/// adlarını <see cref="CryptoAlgorithmInfo"/> kayıtlarına bağlar.
///
/// Çözümleme iki yoldan yapılır:
///   1. <b>Tip üzerinden</b> — sembol kimliğiyle, taban zinciri yukarı doğru
///      yürünerek. Böylece <c>AesManaged</c> → <c>Aes</c>, <c>SHA1Managed</c> →
///      <c>SHA1</c> ve hedef koddaki türetilmiş sınıflar da çözümlenir.
///      En türemiş eşleşme kazanır; soyut taban tipler (<c>HashAlgorithm</c>)
///      yalnızca somut bir eşleşme yoksa kullanılır.
///   2. <b>Ad üzerinden</b> — <c>HashAlgorithm.Create("SHA256")</c>,
///      <c>HashAlgorithmName.SHA256</c> gibi, algoritmanın adıyla seçildiği
///      yerler için. Ad <see cref="AlgorithmNames.Normalize"/> ile normalize edilir.
///
/// Tabloda ad alanı metni aranmaz: tipler derlemeden gerçek sembol olarak
/// çözümlenir, çözümlenemeyen tipler (hedef çerçevede olmayanlar) sessizce atlanır.
/// </summary>
public sealed class CryptoAssetCatalog
{
    private static readonly ConditionalWeakTable<Compilation, CryptoAssetCatalog> Cache = new();

    /// <summary>Kriptografi ad alanında olmayan ama kripto amaçlı kullanıldığında kritik olan tip.</summary>
    private const string SystemRandomMetadataName = "System.Random";

    /// <summary>
    /// Tip tablosu. Sıra önemsizdir (eşleşme taban zinciri yürüyüşüyle bulunur),
    /// okunabilirlik için ilkel türüne göre gruplanmıştır. Anahtar:
    /// System.Security.Cryptography altındaki kısa ad.
    /// </summary>
    private static readonly ImmutableArray<(string TypeName, CryptoAlgorithmInfo Info)> CryptoTypeEntries =
        ImmutableArray.Create<(string, CryptoAlgorithmInfo)>(
            // ---- Özet (hash) ----
            ("MD5", Hash("MD5", QuantumStatus.ClassicallyWeak, 0, null, "1.2.840.113549.2.5",
                "Çakışma saldırıları pratikte uygulanabilir; özet için kullanılmamalı.")),
            ("SHA1", Hash("SHA-1", QuantumStatus.ClassicallyWeak, 0, null, "1.3.14.3.2.26",
                "Çakışma saldırıları pratikte uygulanabilir (SHAttered); emekli algoritma.")),
            ("SHA256", Hash("SHA-256", QuantumStatus.QuantumResistant, 128, 2, "2.16.840.1.101.3.4.2.1")),
            ("SHA384", Hash("SHA-384", QuantumStatus.QuantumResistant, 192, 4, "2.16.840.1.101.3.4.2.2")),
            ("SHA512", Hash("SHA-512", QuantumStatus.QuantumResistant, 256, 4, "2.16.840.1.101.3.4.2.3")),
            ("SHA3_256", Hash("SHA3-256", QuantumStatus.QuantumResistant, 128, 2, "2.16.840.1.101.3.4.2.8")),
            ("SHA3_384", Hash("SHA3-384", QuantumStatus.QuantumResistant, 192, 4, "2.16.840.1.101.3.4.2.9")),
            ("SHA3_512", Hash("SHA3-512", QuantumStatus.QuantumResistant, 256, 4, "2.16.840.1.101.3.4.2.10")),
            ("Shake128", Xof("SHAKE128", 128)),
            ("Shake256", Xof("SHAKE256", 256)),

            // Soyut taban: özet algoritması koddan belirlenemediğinde.
            ("HashAlgorithm", new CryptoAlgorithmInfo
            {
                Family = "Belirlenemeyen özet algoritması",
                Primitive = CryptoPrimitive.Hash,
                QuantumStatus = QuantumStatus.Unknown,
                Description = "Özet algoritması çalışma anında seçiliyor; kodda sabit bir ad yok.",
            }),

            // ---- Mesaj doğrulama kodu (MAC) ----
            ("HMACMD5", Mac("HMAC-MD5", QuantumStatus.ClassicallyWeak, 0, null,
                "MD5 tabanlı; emekli bir özet ilkeli seçiliyor.")),
            ("HMACSHA1", Mac("HMAC-SHA1", QuantumStatus.ClassicallyWeak, 160, "1.2.840.113549.2.7",
                "MAC olarak kırılmış değil, ancak SHA-1 tabanlı olduğu için emekli sayılıyor.")),
            ("HMACSHA256", Mac("HMAC-SHA256", QuantumStatus.QuantumResistant, 128, "1.2.840.113549.2.9")),
            ("HMACSHA384", Mac("HMAC-SHA384", QuantumStatus.QuantumResistant, 192, "1.2.840.113549.2.10")),
            ("HMACSHA512", Mac("HMAC-SHA512", QuantumStatus.QuantumResistant, 256, "1.2.840.113549.2.11")),
            ("HMACSHA3_256", Mac("HMAC-SHA3-256", QuantumStatus.QuantumResistant, 128, null)),
            ("HMACSHA3_384", Mac("HMAC-SHA3-384", QuantumStatus.QuantumResistant, 192, null)),
            ("HMACSHA3_512", Mac("HMAC-SHA3-512", QuantumStatus.QuantumResistant, 256, null)),
            ("MACTripleDES", Mac("MAC-TripleDES", QuantumStatus.ClassicallyWeak, 112, null,
                "TripleDES tabanlı CBC-MAC; emekli blok şifreleyici.")),
            ("AesCmac", Mac("AES-CMAC", QuantumStatus.QuantumResistant, 128, null)),
            ("Kmac128", Mac("KMAC128", QuantumStatus.QuantumResistant, 128, null)),
            ("Kmac256", Mac("KMAC256", QuantumStatus.QuantumResistant, 256, null)),
            ("HMAC", Mac("HMAC", QuantumStatus.Unknown, null, null,
                "HMAC'in özet ilkeli koddan belirlenemiyor.")),
            ("KeyedHashAlgorithm", Mac("Belirlenemeyen MAC", QuantumStatus.Unknown, null, null,
                "MAC algoritması çalışma anında seçiliyor.")),

            // ---- Simetrik blok şifreleyiciler ----
            ("Aes", new CryptoAlgorithmInfo
            {
                Family = "AES",
                Primitive = CryptoPrimitive.BlockCipher,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Scale = SecurityLevelScale.SymmetricKeySize,
                KeySizeInName = true,
                AesParameterizedOid = true,
            }),
            ("Rijndael", new CryptoAlgorithmInfo
            {
                Family = "Rijndael",
                Primitive = CryptoPrimitive.BlockCipher,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Scale = SecurityLevelScale.SymmetricKeySize,
                KeySizeInName = true,
                Description = "AES'in standart dışı blok boylarına da izin veren atası; "
                    + ".NET'te kullanımdan kaldırıldı.",
            }),
            ("DES", new CryptoAlgorithmInfo
            {
                Family = "DES",
                Primitive = CryptoPrimitive.BlockCipher,
                QuantumStatus = QuantumStatus.ClassicallyWeak,
                FixedKeySizeBits = 56,
                ClassicalSecurityLevel = 56,
                Description = "56 bit anahtar; kaba kuvvetle kırılabilir.",
            }),
            ("TripleDES", new CryptoAlgorithmInfo
            {
                Family = "TripleDES",
                Primitive = CryptoPrimitive.BlockCipher,
                QuantumStatus = QuantumStatus.ClassicallyWeak,
                FixedKeySizeBits = 168,
                ClassicalSecurityLevel = 112,
                Description = "64 bit blok boyu nedeniyle Sweet32'ye açık; NIST 2023'te emekli etti.",
            }),
            ("RC2", new CryptoAlgorithmInfo
            {
                Family = "RC2",
                Primitive = CryptoPrimitive.BlockCipher,
                QuantumStatus = QuantumStatus.ClassicallyWeak,
                Description = "Değişken ve kısa anahtar boylu, emekli blok şifreleyici.",
            }),
            ("SymmetricAlgorithm", new CryptoAlgorithmInfo
            {
                Family = "Belirlenemeyen simetrik şifreleyici",
                Primitive = CryptoPrimitive.BlockCipher,
                QuantumStatus = QuantumStatus.Unknown,
                Description = "Simetrik algoritma çalışma anında seçiliyor.",
            }),

            // ---- Kimliği doğrulanmış şifreleme (AEAD) ----
            ("AesGcm", Aead("AES", CryptoMode.Gcm, keySizeInName: true,
                scale: SecurityLevelScale.SymmetricKeySize, aesParameterizedOid: true)),
            ("AesCcm", Aead("AES", CryptoMode.Ccm, keySizeInName: true,
                scale: SecurityLevelScale.SymmetricKeySize, aesParameterizedOid: true)),
            ("ChaCha20Poly1305", Aead("ChaCha20-Poly1305", null, keySizeInName: false,
                scale: SecurityLevelScale.Fixed, classicalSecurityLevel: 256)),

            // ---- Asimetrik (kuantuma dayanıksız) ----
            ("RSA", new CryptoAlgorithmInfo
            {
                Family = "RSA",
                Primitive = CryptoPrimitive.Pke,
                QuantumStatus = QuantumStatus.QuantumVulnerable,
                Scale = SecurityLevelScale.IntegerFactorization,
                KeySizeInName = true,
                Oid = "1.2.840.113549.1.1.1",
                Description = "Tamsayı çarpanlarına ayırmaya dayanır; Shor algoritmasıyla kırılır.",
            }),
            ("DSA", new CryptoAlgorithmInfo
            {
                Family = "DSA",
                Primitive = CryptoPrimitive.Signature,
                QuantumStatus = QuantumStatus.QuantumVulnerable,
                Scale = SecurityLevelScale.IntegerFactorization,
                KeySizeInName = true,
                Oid = "1.2.840.10040.4.1",
                Description = "Ayrık logaritmaya dayanır; Shor algoritmasıyla kırılır.",
            }),
            ("ECDsa", new CryptoAlgorithmInfo
            {
                Family = "ECDSA",
                Primitive = CryptoPrimitive.Signature,
                QuantumStatus = QuantumStatus.QuantumVulnerable,
                Scale = SecurityLevelScale.EllipticCurve,
                Oid = "1.2.840.10045.2.1",
                Description = "Eliptik eğri ayrık logaritmasına dayanır; Shor algoritmasıyla kırılır.",
            }),
            ("ECDiffieHellman", new CryptoAlgorithmInfo
            {
                Family = "ECDH",
                Primitive = CryptoPrimitive.KeyAgree,
                QuantumStatus = QuantumStatus.QuantumVulnerable,
                Scale = SecurityLevelScale.EllipticCurve,
                Description = "Eliptik eğri anahtar anlaşması; Shor algoritmasıyla kırılır.",
            }),
            ("AsymmetricAlgorithm", new CryptoAlgorithmInfo
            {
                Family = "Belirlenemeyen asimetrik algoritma",
                Primitive = CryptoPrimitive.Unknown,
                QuantumStatus = QuantumStatus.QuantumVulnerable,
                Description = "Somut tip gizli (ör. sertifikadan gelen anahtar); .NET'teki tüm "
                    + "AsymmetricAlgorithm türevleri kuantuma dayanıksızdır.",
            }),

            // ---- Kuantum sonrası (NIST standartları) ----
            ("MLKem", new CryptoAlgorithmInfo
            {
                Family = "ML-KEM",
                Primitive = CryptoPrimitive.Kem,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Description = "FIPS 203 anahtar kapsülleme mekanizması (Kyber).",
            }),
            ("MLDsa", new CryptoAlgorithmInfo
            {
                Family = "ML-DSA",
                Primitive = CryptoPrimitive.Signature,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Description = "FIPS 204 imza şeması (Dilithium).",
            }),
            ("SlhDsa", new CryptoAlgorithmInfo
            {
                Family = "SLH-DSA",
                Primitive = CryptoPrimitive.Signature,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Description = "FIPS 205 özet tabanlı imza şeması (SPHINCS+).",
            }),

            // ---- Anahtar türetme ----
            ("Rfc2898DeriveBytes", new CryptoAlgorithmInfo
            {
                Family = "PBKDF2",
                Primitive = CryptoPrimitive.Kdf,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Oid = "1.2.840.113549.1.5.12",
                Description = "Parola tabanlı anahtar türetme; gücü yineleme sayısına ve "
                    + "özet ilkeline bağlı.",
            }),
            ("PasswordDeriveBytes", new CryptoAlgorithmInfo
            {
                Family = "PBKDF1",
                Primitive = CryptoPrimitive.Kdf,
                QuantumStatus = QuantumStatus.ClassicallyWeak,
                Description = "PBKDF1 (SHA-1 tabanlı) ve .NET'te kullanımdan kaldırıldı; "
                    + "PBKDF2 ya da Argon2 kullanın.",
            }),
            ("HKDF", new CryptoAlgorithmInfo
            {
                Family = "HKDF",
                Primitive = CryptoPrimitive.Kdf,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Description = "RFC 5869 çıkarma-genişletme anahtar türetme.",
            }),
            ("DeriveBytes", new CryptoAlgorithmInfo
            {
                Family = "Belirlenemeyen anahtar türetme",
                Primitive = CryptoPrimitive.Kdf,
                QuantumStatus = QuantumStatus.Unknown,
            }),

            // ---- Rastgelelik ----
            ("RandomNumberGenerator", new CryptoAlgorithmInfo
            {
                Family = "CSPRNG",
                Primitive = CryptoPrimitive.Drbg,
                QuantumStatus = QuantumStatus.QuantumResistant,
                Description = "İşletim sisteminin kriptografik rastgele sayı üreteci.",
            }));

    /// <summary>
    /// Normalize edilmiş algoritma adları (<see cref="AlgorithmNames.Normalize"/>
    /// çıktısı biçiminde: büyük harf, ayırıcısız). Değer, tip tablosundaki kısa addır;
    /// aynı aileye birden çok yazım gidebilir.
    /// </summary>
    private static readonly ImmutableDictionary<string, string> NameAliases =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["MD5"] = "MD5",
            ["MD5CNG"] = "MD5",
            ["MD5CRYPTOSERVICEPROVIDER"] = "MD5",
            // .NET'te "SHA" adı SHA-1 demektir.
            ["SHA"] = "SHA1",
            ["SHA1"] = "SHA1",
            ["SHA1CNG"] = "SHA1",
            ["SHA1MANAGED"] = "SHA1",
            ["SHA1CRYPTOSERVICEPROVIDER"] = "SHA1",
            ["SHA256"] = "SHA256",
            ["SHA2256"] = "SHA256",
            ["SHA256CNG"] = "SHA256",
            ["SHA256MANAGED"] = "SHA256",
            ["SHA256CRYPTOSERVICEPROVIDER"] = "SHA256",
            ["SHA384"] = "SHA384",
            ["SHA384CNG"] = "SHA384",
            ["SHA384MANAGED"] = "SHA384",
            ["SHA512"] = "SHA512",
            ["SHA512CNG"] = "SHA512",
            ["SHA512MANAGED"] = "SHA512",
            ["SHA3256"] = "SHA3_256",
            ["SHA3384"] = "SHA3_384",
            ["SHA3512"] = "SHA3_512",
            ["SHAKE128"] = "Shake128",
            ["SHAKE256"] = "Shake256",
            ["HMACMD5"] = "HMACMD5",
            ["HMACSHA1"] = "HMACSHA1",
            ["HMACSHA256"] = "HMACSHA256",
            ["HMACSHA384"] = "HMACSHA384",
            ["HMACSHA512"] = "HMACSHA512",
            ["HMACSHA3256"] = "HMACSHA3_256",
            ["HMACSHA3384"] = "HMACSHA3_384",
            ["HMACSHA3512"] = "HMACSHA3_512",
            ["MACTRIPLEDES"] = "MACTripleDES",
            ["AES"] = "Aes",
            ["AESMANAGED"] = "Aes",
            ["AESCRYPTOSERVICEPROVIDER"] = "Aes",
            ["AESCNG"] = "Aes",
            ["AESGCM"] = "AesGcm",
            ["AESCCM"] = "AesCcm",
            ["RIJNDAEL"] = "Rijndael",
            ["RIJNDAELMANAGED"] = "Rijndael",
            ["DES"] = "DES",
            ["DESCRYPTOSERVICEPROVIDER"] = "DES",
            ["TRIPLEDES"] = "TripleDES",
            ["TRIPLEDESCNG"] = "TripleDES",
            ["TRIPLEDESCRYPTOSERVICEPROVIDER"] = "TripleDES",
            ["3DES"] = "TripleDES",
            ["DESEDE"] = "TripleDES",
            ["DESEDE3"] = "TripleDES",
            ["RC2"] = "RC2",
            ["RC2CRYPTOSERVICEPROVIDER"] = "RC2",
            ["RSA"] = "RSA",
            ["RSACNG"] = "RSA",
            ["RSACRYPTOSERVICEPROVIDER"] = "RSA",
            ["RSAPKCS1"] = "RSA",
            ["RSAOAEP"] = "RSA",
            ["DSA"] = "DSA",
            ["DSACNG"] = "DSA",
            ["DSACRYPTOSERVICEPROVIDER"] = "DSA",
            ["ECDSA"] = "ECDsa",
            ["ECDSACNG"] = "ECDsa",
            ["ECDH"] = "ECDiffieHellman",
            ["ECDIFFIEHELLMAN"] = "ECDiffieHellman",
            ["ECDIFFIEHELLMANCNG"] = "ECDiffieHellman",
            ["PBKDF2"] = "Rfc2898DeriveBytes",
            ["RFC2898DERIVEBYTES"] = "Rfc2898DeriveBytes",
            ["PASSWORDDERIVEBYTES"] = "PasswordDeriveBytes",
            ["HKDF"] = "HKDF",
            ["MLKEM"] = "MLKem",
            ["MLDSA"] = "MLDsa",
            ["SLHDSA"] = "SlhDsa",
            ["RNGCRYPTOSERVICEPROVIDER"] = "RandomNumberGenerator",
            ["RANDOMNUMBERGENERATOR"] = "RandomNumberGenerator",
        }.ToImmutableDictionary(StringComparer.Ordinal);

    /// <summary>
    /// NIST SP 800-57'ye göre tamsayı çarpanlarına ayırma / ayrık logaritma
    /// tabanlı (RSA, DSA) modül boylarının klasik güvenlik düzeyi.
    /// </summary>
    private static readonly ImmutableArray<(int Modulus, int Level)> FactorizationLevels =
        ImmutableArray.Create((1024, 80), (2048, 112), (3072, 128), (7680, 192), (15360, 256));

    private readonly Dictionary<INamedTypeSymbol, CryptoAlgorithmInfo> _byType;
    private readonly Dictionary<string, CryptoAlgorithmInfo> _byName;

    private CryptoAssetCatalog(Compilation compilation)
    {
        var table = CryptoTypeTable.For(compilation);

        _byType = new Dictionary<INamedTypeSymbol, CryptoAlgorithmInfo>(SymbolEqualityComparer.Default);
        _byName = new Dictionary<string, CryptoAlgorithmInfo>(StringComparer.Ordinal);

        var infoByTypeName = new Dictionary<string, CryptoAlgorithmInfo>(StringComparer.Ordinal);

        foreach (var (typeName, info) in CryptoTypeEntries)
        {
            infoByTypeName[typeName] = info;

            // Çerçevede olmayan tipler (ör. .NET 8'de bulunmayan ML-KEM) sessizce atlanır.
            if (table.Crypto(typeName) is { } symbol)
            {
                _byType[symbol] = info;
            }
        }

        // System.Random kriptografi ad alanında değil, ama kripto amaçlı
        // kullanıldığında envanterin en kritik kalemlerinden biri (bkz. CRY004).
        if (table.Type(SystemRandomMetadataName) is { } randomType)
        {
            _byType[randomType] = SystemRandom;
        }

        foreach (var (alias, typeName) in NameAliases)
        {
            if (infoByTypeName.TryGetValue(typeName, out var info))
            {
                _byName[alias] = info;
            }
        }
    }

    /// <summary><c>System.Random</c>: kriptografik olmayan rastgelelik.</summary>
    public static CryptoAlgorithmInfo SystemRandom { get; } = new()
    {
        Family = "System.Random",
        Primitive = CryptoPrimitive.Drbg,
        QuantumStatus = QuantumStatus.ClassicallyWeak,
        ClassicalSecurityLevel = 0,
        Description = "Kriptografik olmayan sözde rastgele üreteç: durumu gözlemlenebilir, "
            + "çıktısı öngörülebilir.",
    };

    public static CryptoAssetCatalog For(Compilation compilation)
        => Cache.GetValue(compilation, static key => new CryptoAssetCatalog(key));

    /// <summary>
    /// Tipi, taban zinciri yukarı doğru yürüyerek katalogda arar; en türemiş
    /// eşleşme kazanır. Bulunamazsa null.
    /// </summary>
    public CryptoAlgorithmInfo? Lookup(ITypeSymbol? type)
    {
        for (var current = type; current is not null; current = current.BaseType)
        {
            if (current.OriginalDefinition is INamedTypeSymbol named && _byType.TryGetValue(named, out var info))
            {
                return info;
            }
        }

        return null;
    }

    /// <summary>Algoritma adını (ör. "SHA-256", "3DES") katalogda arar.</summary>
    public CryptoAlgorithmInfo? LookupName(string? name)
    {
        var normalized = AlgorithmNames.Normalize(name);
        return normalized is not null && _byName.TryGetValue(normalized, out var info) ? info : null;
    }

    /// <summary>
    /// Koddan okunan parametrelerle birlikte klasik güvenlik düzeyi (bit);
    /// hesaplanamıyorsa null.
    /// </summary>
    public static int? ClassicalSecurityLevel(CryptoAlgorithmInfo info, int? keySizeBits, string? curve)
        => info.Scale switch
        {
            SecurityLevelScale.SymmetricKeySize => keySizeBits ?? info.ClassicalSecurityLevel,

            SecurityLevelScale.IntegerFactorization when keySizeBits is { } modulus
                => FactorizationLevel(modulus),

            SecurityLevelScale.EllipticCurve when CurveSizeBits(curve) is { } bits => bits / 2,

            _ => info.ClassicalSecurityLevel,
        };

    /// <summary>
    /// NIST kuantum güvenlik kategorisi (1-5). Kuantuma dayanıksız aileler için 0:
    /// Shor algoritması bu ailelere kuantum güvenliği bırakmaz.
    /// </summary>
    public static int? NistQuantumSecurityLevel(CryptoAlgorithmInfo info, int? keySizeBits)
    {
        if (info.QuantumStatus == QuantumStatus.QuantumVulnerable)
        {
            return 0;
        }

        if (info.Scale == SecurityLevelScale.SymmetricKeySize)
        {
            // NIST PQC kategorileri: 1 = AES-128, 3 = AES-192, 5 = AES-256 anahtar arama.
            return keySizeBits switch
            {
                128 => 1,
                192 => 3,
                256 => 5,
                _ => info.NistQuantumSecurityLevel,
            };
        }

        return info.NistQuantumSecurityLevel;
    }

    /// <summary>
    /// AES'in OID'i anahtar boyu ve moda göre değişir (NIST,
    /// 2.16.840.1.101.3.4.1 altında); ikisi birlikte bilinmiyorsa null.
    /// </summary>
    public static string? AesOid(int? keySizeBits, CryptoMode? mode)
    {
        var block = keySizeBits switch
        {
            128 => 0,
            192 => 20,
            256 => 40,
            _ => -1,
        };

        var offset = mode switch
        {
            CryptoMode.Ecb => 1,
            CryptoMode.Cbc => 2,
            CryptoMode.Ofb => 3,
            CryptoMode.Cfb => 4,
            CryptoMode.Gcm => 6,
            CryptoMode.Ccm => 7,
            _ => -1,
        };

        return block < 0 || offset < 0 ? null : $"2.16.840.1.101.3.4.1.{block + offset}";
    }

    /// <summary>Eğri adından bit boyu: "nistP256" → 256, "brainpoolP384r1" → 384.</summary>
    public static int? CurveSizeBits(string? curve)
    {
        if (string.IsNullOrEmpty(curve))
        {
            return null;
        }

        var digits = new string(curve.Where(char.IsAsciiDigit).ToArray());

        // secp256r1 → "2561"; sondaki sürüm eki atılarak 3 haneye indirilir.
        while (digits.Length > 3)
        {
            digits = digits[..^1];
        }

        return int.TryParse(digits, out var bits) && bits is >= 160 and <= 571 ? bits : null;
    }

    private static int FactorizationLevel(int modulus)
    {
        var level = 0;

        foreach (var (threshold, bits) in FactorizationLevels)
        {
            if (modulus >= threshold)
            {
                level = bits;
            }
        }

        // 1024 bitin altı NIST tablosunda yok: kırılmış kabul edilir.
        return level;
    }

    private static CryptoAlgorithmInfo Hash(
        string family,
        QuantumStatus status,
        int? classicalLevel,
        int? nistLevel,
        string? oid,
        string? description = null)
        => new()
        {
            Family = family,
            Primitive = CryptoPrimitive.Hash,
            QuantumStatus = status,
            ClassicalSecurityLevel = classicalLevel,
            NistQuantumSecurityLevel = nistLevel,
            Oid = oid,
            Description = description,
        };

    private static CryptoAlgorithmInfo Xof(string family, int classicalLevel)
        => new()
        {
            Family = family,
            Primitive = CryptoPrimitive.Xof,
            QuantumStatus = QuantumStatus.QuantumResistant,
            ClassicalSecurityLevel = classicalLevel,
        };

    private static CryptoAlgorithmInfo Mac(
        string family,
        QuantumStatus status,
        int? classicalLevel,
        string? oid,
        string? description = null)
        => new()
        {
            Family = family,
            Primitive = CryptoPrimitive.Mac,
            QuantumStatus = status,
            ClassicalSecurityLevel = classicalLevel,
            Oid = oid,
            Description = description,
        };

    private static CryptoAlgorithmInfo Aead(
        string family,
        CryptoMode? mode,
        bool keySizeInName,
        SecurityLevelScale scale,
        int? classicalSecurityLevel = null,
        bool aesParameterizedOid = false)
        => new()
        {
            Family = family,
            Primitive = CryptoPrimitive.Ae,
            QuantumStatus = QuantumStatus.QuantumResistant,
            FixedMode = mode,
            // AEAD şemalarında blok dolgusu yoktur.
            FixedPadding = CryptoPadding.Raw,
            KeySizeInName = keySizeInName,
            Scale = scale,
            ClassicalSecurityLevel = classicalSecurityLevel,
            AesParameterizedOid = aesParameterizedOid,
        };
}
