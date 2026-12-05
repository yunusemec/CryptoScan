using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CorpusV3.Cry005.DevCertificateBuilderNs
{
    public sealed class DevCertificateBuilder
    {
        private string _subject = "CN=localhost";
        private TimeSpan _lifetime = TimeSpan.FromDays(30);
        private bool _serverAuth = true;

        public DevCertificateBuilder WithSubject(string subject) { _subject = subject; return this; }
        public DevCertificateBuilder ValidFor(TimeSpan lifetime) { _lifetime = lifetime; return this; }
        public DevCertificateBuilder ClientOnly() { _serverAuth = false; return this; }

        public X509Certificate2 Build()
        {
            using var key = CreateKey();
            var request = new CertificateRequest(_subject, key, HashAlgorithmName.SHA384);
            var oid = _serverAuth ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2";
            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(oid) }, critical: false));
            DateTimeOffset now = DateTimeOffset.UtcNow;
            return request.CreateSelfSigned(now.AddMinutes(-5), now.Add(_lifetime));
        }

        private static ECDsa CreateKey() =>
            // EXPECT: CRY005
            ECDsa.Create(ECCurve.NamedCurves.nistP384);
    }
}
