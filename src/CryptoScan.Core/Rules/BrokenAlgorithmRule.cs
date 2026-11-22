using System.Collections.Immutable;
using CryptoScan.Core.Model;

namespace CryptoScan.Core.Rules;

/// <summary>
/// CRY001 — Eski/kırık algoritma: MD5, SHA-1, DES, TripleDES (3DES), RC2 ve bu
/// özetleri kullanan HMAC'ler.
///
/// Aileler taban tip zinciriyle tanındığı için <c>MD5CryptoServiceProvider</c>,
/// <c>SHA1Managed</c>, <c>TripleDESCng</c> gibi türevler ve <c>using X = ...</c>
/// ile yazılmış alias'lar da kapsamdadır. Tespit yolları için
/// <see cref="AlgorithmFamilyRule"/> belgelerine bakın.
///
/// HMACMD5/HMACSHA1 bilinçli olarak kapsamda: ikisi de kırık/emekli bir özet
/// ilkelini seçiyor. Yorumda, string'de ya da değişken adında geçen "MD5" metni
/// bulgu üretmez; ad yalnızca gerçekten bir kripto API'sinin algoritma-adı
/// parametresine gittiğinde dikkate alınır.
/// </summary>
public sealed class BrokenAlgorithmRule : AlgorithmFamilyRule
{
    public override string RuleId => "CRY001";

    public override string Title => "Eski/kırık kriptografik algoritma";

    public override Severity DefaultSeverity => Severity.High;

    protected override ImmutableArray<string> FamilySimpleNames { get; } = ImmutableArray.Create(
        "MD5",
        "SHA1",
        "DES",
        "TripleDES",
        "RC2",
        "HMACMD5",
        "HMACSHA1");

    /// <summary>
    /// CryptoConfig/HashAlgorithm.Create gibi API'lerin kabul ettiği ad yazımları
    /// (normalize edilmiş: büyük harf, ayırıcısız, ad alanı öneki atılmış).
    /// "SHA" .NET'te SHA-1 demektir.
    /// </summary>
    protected override ImmutableHashSet<string> SelectableAlgorithmNames { get; } = ImmutableHashSet.Create(
        StringComparer.Ordinal,
        "MD5",
        "MD5CNG",
        "MD5CRYPTOSERVICEPROVIDER",
        "SHA",
        "SHA1",
        "SHA1CNG",
        "SHA1MANAGED",
        "SHA1CRYPTOSERVICEPROVIDER",
        "DES",
        "DESCRYPTOSERVICEPROVIDER",
        "TRIPLEDES",
        "TRIPLEDESCNG",
        "TRIPLEDESCRYPTOSERVICEPROVIDER",
        "3DES",
        "DESEDE",
        "DESEDE3",
        "RC2",
        "RC2CRYPTOSERVICEPROVIDER",
        "HMACMD5",
        "HMACSHA1",
        "OAEPSHA1");

    protected override string CreationMessage(string algorithm)
        => $"{algorithm} artık güvenli sayılmıyor (kırık/emekli algoritma). "
           + "Özet için SHA-256/SHA-3, simetrik şifreleme için AES-GCM kullanın.";

    protected override string SelectionMessage(string algorithm)
        => $"Kriptografik algoritma adıyla \"{algorithm}\" olarak seçiliyor; bu algoritma artık "
           + "güvenli sayılmıyor. Özet için SHA-256/SHA-3, simetrik şifreleme için AES-GCM kullanın.";
}
