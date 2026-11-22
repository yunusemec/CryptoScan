using System.Collections.Immutable;
using CryptoScan.Core.Model;

namespace CryptoScan.Core.Rules;

/// <summary>
/// CRY005 — Kuantuma dayanıksız asimetrik algoritma: RSA, DSA, ECDsa, ECDiffieHellman.
///
/// Shor algoritması bu ailelerin tamamını (tamsayı çarpanlarına ayırma ve ayrık
/// logaritma) kırar; .NET 8'de <c>AsymmetricAlgorithm</c> türevlerinin hepsi bu
/// kapsamdadır, bu yüzden taban sınıf da aile listesinde: böylece
/// <c>cert.PrivateKey</c> gibi, somut tipi gizleyen anahtar erişimleri de görülür.
/// İmza/anahtar değişimi formatlayıcıları da (RSAPKCS1SignatureFormatter,
/// DSASignatureDeformatter) taban sınıfları üzerinden kapsama girer.
///
/// Bulgu, anahtarın/algoritmanın koda girdiği satıra konur: <c>RSA.Create()</c>,
/// <c>new ECDsaCng()</c>, <c>cert.GetRSAPrivateKey()</c>. Nesnenin sonraki
/// kullanımları (<c>rsa.SignData(...)</c>) ayrıca bildirilmez.
/// </summary>
public sealed class QuantumVulnerableAlgorithmRule : AlgorithmFamilyRule
{
    public override string RuleId => "CRY005";

    public override string Title => "Kuantuma dayanıksız asimetrik algoritma";

    /// <summary>
    /// Bugün kırılmış değil, kuantum sonrası geçiş borcu: orta önem.
    /// (Karşılaştırma: CRY001/CRY002/CRY004 yüksek, CRY003 kritik.)
    /// </summary>
    public override Severity DefaultSeverity => Severity.Medium;

    protected override ImmutableArray<string> FamilySimpleNames { get; } = ImmutableArray.Create(
        "RSA",
        "DSA",
        "ECDsa",
        "ECDiffieHellman",
        "AsymmetricAlgorithm",
        "AsymmetricSignatureFormatter",
        "AsymmetricSignatureDeformatter",
        "AsymmetricKeyExchangeFormatter",
        "AsymmetricKeyExchangeDeformatter");

    protected override ImmutableHashSet<string> SelectableAlgorithmNames { get; } = ImmutableHashSet.Create(
        StringComparer.Ordinal,
        "RSA",
        "RSACNG",
        "RSACRYPTOSERVICEPROVIDER",
        "DSA",
        "DSACNG",
        "DSACRYPTOSERVICEPROVIDER",
        "ECDSA",
        "ECDSACNG",
        "ECDH",
        "ECDIFFIEHELLMAN",
        "ECDIFFIEHELLMANCNG",
        "RSAPKCS1",
        "RSAOAEP");

    protected override string CreationMessage(string algorithm)
        => $"{algorithm} kuantum bilgisayarlara dayanıksız (Shor algoritması). Kuantum sonrası "
           + "geçiş için ML-KEM/ML-DSA gibi NIST standartlarına ya da hibrit şemalara yönelin.";

    protected override string SelectionMessage(string algorithm)
        => $"Asimetrik algoritma adıyla \"{algorithm}\" olarak seçiliyor; bu aile kuantum "
           + "bilgisayarlara dayanıksız. ML-KEM/ML-DSA gibi kuantum sonrası şemaları değerlendirin.";
}
