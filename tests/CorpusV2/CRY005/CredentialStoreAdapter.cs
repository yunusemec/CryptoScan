using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;

namespace Fabrikam.Platform.Credentials;

public interface ICertificateSource
{
    Task<IReadOnlyList<X509Certificate2>> LoadAsync(string subjectPrefix);
}

public sealed class CredentialStoreAdapter
{
    private readonly ICertificateSource _source;

    public CredentialStoreAdapter(ICertificateSource source) => _source = source;

    public async Task<byte[]> UnwrapAsync(string subjectPrefix, byte[] wrappedKey)
    {
        IReadOnlyList<X509Certificate2> certificates = await _source.LoadAsync(subjectPrefix).ConfigureAwait(false);
        X509Certificate2 current = certificates
            .Where(c => c.HasPrivateKey && c.NotAfter > DateTime.UtcNow)
            .OrderByDescending(c => c.NotAfter)
            .FirstOrDefault()
            ?? throw new InvalidOperationException($"No usable certificate for '{subjectPrefix}'.");
        return WithKey(current, key => key.Decrypt(wrappedKey, RSAEncryptionPadding.OaepSHA256));
    }

    private static T WithKey<T>(X509Certificate2 certificate, Func<RSA, T> use)
    {
        // EXPECT: CRY005
        using RSA key = certificate.GetRSAPrivateKey() ?? throw new NotSupportedException("Certificate does not carry an RSA key.");
        return use(key);
    }
}
