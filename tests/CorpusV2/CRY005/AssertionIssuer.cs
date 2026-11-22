using System;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Sso.Assertions;

public sealed class AssertionIssuer : IDisposable
{
    private readonly RSA _signingKey;

    public AssertionIssuer()
    {
        // EXPECT: CRY005
        _signingKey = RSA.Create(2048);
    }

    public string Issue(string subject, DateTimeOffset expires)
    {
        string payload = $"{subject}|{expires.ToUnixTimeSeconds()}";
        byte[] signature = _signingKey.SignData(Encoding.UTF8.GetBytes(payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        return $"{payload}|{Convert.ToBase64String(signature)}";
    }

    public string PublicKeyPem() => _signingKey.ExportSubjectPublicKeyInfoPem();

    public void Dispose() => _signingKey.Dispose();
}
