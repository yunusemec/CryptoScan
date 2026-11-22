using System;
using System.Security.Cryptography;
using KeyPair = System.Security.Cryptography.RSACryptoServiceProvider;

namespace Corpus.Cry005.AliasedRsaProvider
{
    public sealed class LicenseVerifier
    {
        private readonly string _publicKeyXml;

        public LicenseVerifier(string publicKeyXml) => _publicKeyXml = publicKeyXml;

        public bool Verify(byte[] license, byte[] signature)
        {
            // EXPECT: CRY005
            using var kp = new KeyPair();
            kp.FromXmlString(_publicKeyXml);
            return kp.VerifyData(license, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
    }
}
