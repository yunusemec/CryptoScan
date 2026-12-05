using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace CorpusV3.Cry005.FirmwareManifestVerifierNs
{
    public sealed record FirmwareManifest(string Model, string Version, byte[] Payload, byte[] Signature);

    public sealed class FirmwareManifestVerifier
    {
        private readonly X509Certificate2 _vendorCertificate;

        public FirmwareManifestVerifier(X509Certificate2 vendorCertificate) => _vendorCertificate = vendorCertificate;

        public bool Verify(FirmwareManifest manifest)
        {
            byte[] signed = Encoding.UTF8.GetBytes($"{manifest.Model}|{manifest.Version}|")
                .AsSpan().ToArray();
            byte[] message = new byte[signed.Length + manifest.Payload.Length];
            signed.CopyTo(message, 0);
            manifest.Payload.CopyTo(message, signed.Length);

            // EXPECT: CRY005
            using RSA? publicKey = _vendorCertificate.GetRSAPublicKey();
            if (publicKey is null)
                return false;

            return publicKey.VerifyData(message, manifest.Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
    }
}
