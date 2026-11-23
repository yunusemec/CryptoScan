using System.Collections.Immutable;
using CryptoScan.Core.Model;

namespace CryptoScan.Core.Inventory;

/// <summary>
/// Bir kriptografi nesnesi üzerinde çağrılan BCL metodunun hangi kriptografik
/// işleme karşılık geldiğini söyler. Metot adı sembolden gelir, çağrı metninden
/// değil; eşleşme tam ad üzerinden yapılır.
///
/// Bazı adlar bağlama göre farklı işlemdir: <c>GetBytes</c> bir üreteçte
/// rastgele değer üretir, bir anahtar türeticide anahtar türetir;
/// <c>ComputeHash</c> bir özet algoritmasında özet alır, bir MAC'te etiket üretir.
/// Bu yüzden eşleşme ilkel türünü de hesaba katar.
/// </summary>
internal static class CryptoFunctionNames
{
    private static readonly ImmutableDictionary<string, CryptoFunction> ByName =
        new Dictionary<string, CryptoFunction>(StringComparer.Ordinal)
        {
            // Özet
            ["ComputeHash"] = CryptoFunction.Digest,
            ["ComputeHashAsync"] = CryptoFunction.Digest,
            ["HashData"] = CryptoFunction.Digest,
            ["HashDataAsync"] = CryptoFunction.Digest,
            ["TryHashData"] = CryptoFunction.Digest,
            ["TryComputeHash"] = CryptoFunction.Digest,
            ["AppendData"] = CryptoFunction.Digest,
            ["GetHashAndReset"] = CryptoFunction.Digest,
            ["GetCurrentHash"] = CryptoFunction.Digest,

            // Şifreleme / çözme
            ["Encrypt"] = CryptoFunction.Encrypt,
            ["EncryptCbc"] = CryptoFunction.Encrypt,
            ["EncryptEcb"] = CryptoFunction.Encrypt,
            ["EncryptCfb"] = CryptoFunction.Encrypt,
            ["TryEncryptCbc"] = CryptoFunction.Encrypt,
            ["TryEncryptEcb"] = CryptoFunction.Encrypt,
            ["TryEncryptCfb"] = CryptoFunction.Encrypt,
            ["CreateEncryptor"] = CryptoFunction.Encrypt,
            ["Decrypt"] = CryptoFunction.Decrypt,
            ["DecryptCbc"] = CryptoFunction.Decrypt,
            ["DecryptEcb"] = CryptoFunction.Decrypt,
            ["DecryptCfb"] = CryptoFunction.Decrypt,
            ["TryDecryptCbc"] = CryptoFunction.Decrypt,
            ["TryDecryptEcb"] = CryptoFunction.Decrypt,
            ["TryDecryptCfb"] = CryptoFunction.Decrypt,
            ["CreateDecryptor"] = CryptoFunction.Decrypt,

            // İmza / doğrulama
            ["SignData"] = CryptoFunction.Sign,
            ["SignHash"] = CryptoFunction.Sign,
            ["TrySignData"] = CryptoFunction.Sign,
            ["TrySignHash"] = CryptoFunction.Sign,
            ["CreateSignature"] = CryptoFunction.Sign,
            ["VerifyData"] = CryptoFunction.Verify,
            ["VerifyHash"] = CryptoFunction.Verify,
            ["VerifySignature"] = CryptoFunction.Verify,

            // Anahtar üretme
            ["GenerateKey"] = CryptoFunction.Keygen,
            ["GenerateIV"] = CryptoFunction.Keygen,
            ["GenerateKeyPair"] = CryptoFunction.Keygen,

            // Anahtar türetme
            ["Pbkdf2"] = CryptoFunction.Keyderive,
            ["DeriveKey"] = CryptoFunction.Keyderive,
            ["DeriveBytes"] = CryptoFunction.Keyderive,
            ["DeriveKeyMaterial"] = CryptoFunction.Keyderive,
            ["DeriveKeyFromHash"] = CryptoFunction.Keyderive,
            ["DeriveKeyFromHmac"] = CryptoFunction.Keyderive,
            ["DeriveRawSecretAgreement"] = CryptoFunction.Keyderive,
            ["CryptDeriveKey"] = CryptoFunction.Keyderive,
            ["Expand"] = CryptoFunction.Keyderive,
            ["Extract"] = CryptoFunction.Keyderive,

            // Rastgele değer üretme
            ["Fill"] = CryptoFunction.Generate,
            ["GetInt32"] = CryptoFunction.Generate,
            ["GetItems"] = CryptoFunction.Generate,
            ["GetHexString"] = CryptoFunction.Generate,
            ["GetString"] = CryptoFunction.Generate,
            ["Shuffle"] = CryptoFunction.Generate,
            ["Next"] = CryptoFunction.Generate,
            ["NextBytes"] = CryptoFunction.Generate,
            ["NextDouble"] = CryptoFunction.Generate,
            ["NextInt64"] = CryptoFunction.Generate,
            ["NextSingle"] = CryptoFunction.Generate,

            // Anahtar kapsülleme
            ["Encapsulate"] = CryptoFunction.Encapsulate,
            ["Decapsulate"] = CryptoFunction.Decapsulate,
        }.ToImmutableDictionary(StringComparer.Ordinal);

    /// <summary>
    /// Metot adının karşılık geldiği işlem; tanınmayan adlar için null
    /// (envanter yalnızca bildiği işlemleri yazar).
    /// </summary>
    public static CryptoFunction? Resolve(string methodName, CryptoPrimitive primitive)
    {
        if (!ByName.TryGetValue(methodName, out var function))
        {
            // GetBytes bağlama göre değişir; sözlükte yok.
            if (methodName is "GetBytes" or "GetNonZeroBytes")
            {
                return primitive switch
                {
                    CryptoPrimitive.Drbg => CryptoFunction.Generate,
                    CryptoPrimitive.Kdf => CryptoFunction.Keyderive,
                    _ => null,
                };
            }

            return null;
        }

        // MAC'te özet alma çağrıları etiket (tag) üretir.
        if (function == CryptoFunction.Digest && primitive == CryptoPrimitive.Mac)
        {
            return CryptoFunction.Tag;
        }

        // AEAD şemalarında Encrypt/Decrypt etiketi de üretir/doğrular, ama
        // CycloneDX'te asıl işlem şifrelemedir; etiket ayrıca yazılmaz.
        return function;
    }

    /// <summary>
    /// Tek seferlik (one-shot) çağrının adında yazan şifreleme modu:
    /// <c>EncryptEcb</c> → ECB. Mod bildirmeyen adlar için null.
    /// </summary>
    public static (CryptoMode Mode, string Name)? ModeOfOneShot(string methodName)
    {
        var suffix = methodName switch
        {
            "EncryptEcb" or "DecryptEcb" or "TryEncryptEcb" or "TryDecryptEcb" => "ECB",
            "EncryptCbc" or "DecryptCbc" or "TryEncryptCbc" or "TryDecryptCbc" => "CBC",
            "EncryptCfb" or "DecryptCfb" or "TryEncryptCfb" or "TryDecryptCfb" => "CFB",
            _ => null,
        };

        return suffix switch
        {
            "ECB" => (CryptoMode.Ecb, "ECB"),
            "CBC" => (CryptoMode.Cbc, "CBC"),
            "CFB" => (CryptoMode.Cfb, "CFB"),
            _ => null,
        };
    }
}
