using System.Security.Cryptography;

namespace CorpusV3.Cry002.LegacyBlobCipherNs
{
    public sealed class LegacyBlobCipher
    {
        private readonly byte[] _key;

        public LegacyBlobCipher(byte[] key) => _key = key;

        public byte[] Encrypt(byte[] plaintext)
        {
            using var aes = Aes.Create();
            aes.Key = _key;
            // EXPECT: CRY002
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.PKCS7;
            using var encryptor = aes.CreateEncryptor();
            return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
        }
    }
}
