using System.Text.Json.Nodes;
using CryptoScan.Core.Output;
using Json.Schema;

namespace CryptoScan.Tests;

/// <summary>
/// CBOM çıktısının <b>resmî</b> CycloneDX 1.6 JSON şemasıyla doğrulanması.
/// Şema depoda tutulan değiştirilmemiş kopyadır (<c>Schemas/KAYNAK.md</c>),
/// yani bu testler "bizim yorumumuza uyuyor mu" değil, "spesifikasyona uyuyor
/// mu" sorusunu yanıtlar.
/// </summary>
public class CbomSchemaTests
{
    /// <summary>
    /// Beş kuralın hepsini tetikleyen, aynı zamanda güvenli algoritmalar da
    /// içeren örnek: çıktıda hem algoritma hem anahtar malzemesi varlıkları,
    /// mod/dolgu/anahtar boyu/eğri/yineleme parametreleri ve bulgu bağlantıları
    /// bir arada bulunur.
    /// </summary>
    private const string RichSource = """
        using System;
        using System.Security.Cryptography;
        using System.Text;

        public sealed class Vault
        {
            private static readonly byte[] EmbeddedKey = { 1, 2, 3, 4, 5, 6, 7, 8 };
            private static readonly byte[] EmbeddedIv = { 9, 9, 9, 9, 9, 9, 9, 9 };

            public byte[] Legacy(byte[] data)
            {
                var aes = Aes.Create();
                aes.KeySize = 128;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.PKCS7;
                aes.Key = EmbeddedKey;
                aes.IV = EmbeddedIv;
                return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
            }

            public byte[] Modern(byte[] key, byte[] nonce, byte[] data, byte[] tag)
            {
                using var gcm = new AesGcm(key, 16);
                gcm.Encrypt(nonce, data, data, tag);
                return data;
            }

            public byte[] Digest(byte[] data) => SHA256.HashData(data);

            public byte[] LegacyDigest(byte[] data) => MD5.HashData(data);

            public byte[] Mac(byte[] key, byte[] data) => new HMACSHA384(key).ComputeHash(data);

            public byte[] Derive(string password, byte[] salt)
                => new Rfc2898DeriveBytes(password, salt, 210000, HashAlgorithmName.SHA512).GetBytes(32);

            public byte[] Sign(byte[] data)
            {
                using var rsa = RSA.Create(3072);
                return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            }

            public byte[] SignEc(byte[] data)
            {
                using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP521);
                return ecdsa.SignData(data, HashAlgorithmName.SHA512);
            }

            public byte[] Exchange() => ECDiffieHellman.Create().PublicKey.ExportSubjectPublicKeyInfo();

            public byte[] Fresh() => RandomNumberGenerator.GetBytes(32);

            public int WeakToken() => new Random().Next(100000, 999999);

            public object ByName() => CryptoConfig.CreateFromName("3DES");

            public byte[] Password() => Encoding.UTF8.GetBytes("hunter2-cok-gizli");
        }
        """;

    [Fact]
    public void RichScanOutput_ValidatesAgainstTheOfficialSchema()
    {
        var json = CbomJsonWriter.ToJson(TestInventory.Scan(("Vault.cs", RichSource)));

        CycloneDxSchema.AssertValid(json);
    }

    [Fact]
    public void RichScanOutput_ContainsBothAssetKinds()
    {
        var result = TestInventory.Scan(("Vault.cs", RichSource));
        var json = CbomJsonWriter.ToJson(result);

        CycloneDxSchema.AssertValid(json);

        var assetTypes = JsonNode.Parse(json)!["components"]!.AsArray()
            .Select(component => component!["cryptoProperties"]!["assetType"]!.GetValue<string>())
            .Distinct()
            .OrderBy(value => value, StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(new[] { "algorithm", "related-crypto-material" }, assetTypes);
    }

    [Fact]
    public void EmptyInventory_StillValidates()
    {
        const string source = """
            public static class Plain
            {
                public static int Add(int left, int right) => left + right;
            }
            """;

        var json = CbomJsonWriter.ToJson(TestInventory.Scan(("Plain.cs", source)));

        CycloneDxSchema.AssertValid(json);
        Assert.Empty(JsonNode.Parse(json)!["components"]!.AsArray());
    }

    [Theory]
    [InlineData("public static byte[] H(byte[] d) => SHA3_256.HashData(d);")]
    [InlineData("public static byte[] H(byte[] d) => Shake128.HashData(d, 32);")]
    [InlineData("public static SymmetricAlgorithm C() => TripleDES.Create();")]
    [InlineData("public static HashAlgorithm C(string name) => HashAlgorithm.Create(name);")]
    [InlineData("public static AsymmetricAlgorithm C() => DSA.Create(1024);")]
    [InlineData("public static byte[] K(byte[] i, byte[] s) => HKDF.DeriveKey(HashAlgorithmName.SHA256, i, 32, s);")]
    [InlineData("public static byte[] P(byte[] p, byte[] s) => Rfc2898DeriveBytes.Pbkdf2(p, s, 600000, HashAlgorithmName.SHA256, 32);")]
    public void EachAlgorithmShape_ProducesAValidDocument(string member)
    {
        var source = $$"""
            using System.Security.Cryptography;

            public static class Sample
            {
                {{member}}
            }
            """;

        var json = CbomJsonWriter.ToJson(TestInventory.Scan(("Sample.cs", source)));

        CycloneDxSchema.AssertValid(json);
    }

    /// <summary>
    /// Doğrulayıcının gerçekten doğruladığının kanıtı: şemaya aykırı bir belge
    /// reddedilmeli. Bu olmadan "geçerli" sonucu bir şey söylemez.
    /// </summary>
    [Fact]
    public void Validator_RejectsADocumentThatBreaksTheSchema()
    {
        const string invalid = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "components": [
                {
                  "type": "cryptographic-asset",
                  "name": "Uydurma",
                  "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "boyle-bir-ilkel-yok" }
                  }
                }
              ]
            }
            """;

        Assert.False(CycloneDxSchema.Evaluate(invalid).IsValid);
    }

    [Fact]
    public void Validator_RejectsAMissingRequiredField()
    {
        // "name" bileşenler için zorunlu.
        const string invalid = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.6",
              "components": [ { "type": "cryptographic-asset" } ]
            }
            """;

        Assert.False(CycloneDxSchema.Evaluate(invalid).IsValid);
    }

    [Fact]
    public void VendoredSchemaIsTheOfficialOne()
    {
        var bom = JsonSchema.FromFile(Path.Combine(CycloneDxSchema.Directory, "bom-1.6.schema.json"));

        Assert.Equal("http://cyclonedx.org/schema/bom-1.6.schema.json", bom.GetId()?.ToString());
        Assert.Equal(CbomJsonWriter.SchemaUrl, bom.GetId()?.ToString());
    }
}
