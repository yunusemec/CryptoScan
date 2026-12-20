using System.Security.Cryptography;

namespace DemoShop.Licensing;

// Demo örneği (K-41): klasik olarak güvenli ama kuantuma dayanıksız imza; CBOM'da geçiş listesine girer.
public sealed class LicenseSigner
{
    private readonly RSA _rsa = RSA.Create(3072);

    public byte[] Sign(byte[] license)
        => _rsa.SignData(license, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    public static byte[] Fingerprint(byte[] data)
        => SHA256.HashData(data);
}
