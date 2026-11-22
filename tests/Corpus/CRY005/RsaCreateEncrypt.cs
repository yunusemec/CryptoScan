using System;
using System.Security.Cryptography;

namespace Corpus.Cry005.RsaCreateEncrypt
{
    public static class KeyWrap
    {
        public static byte[] WrapKey(byte[] dataKey, out byte[] publicKey)
        {
            // EXPECT: CRY005
            using RSA rsa = RSA.Create(3072);
            publicKey = rsa.ExportSubjectPublicKeyInfo();
            return rsa.Encrypt(dataKey, RSAEncryptionPadding.OaepSHA256);
        }
    }
}
