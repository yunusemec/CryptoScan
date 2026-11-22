// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry001.AesGcmInsteadOfTripleDes
{
    /// <summary>
    /// Migrated from TripleDES (DES-EDE3) to AES-GCM. Key is supplied by the caller.
    /// </summary>
    public sealed class RecordEncryptor
    {
        private readonly byte[] _key;

        public RecordEncryptor(byte[] key) => _key = key;

        public byte[] Encrypt(byte[] plaintext)
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
            byte[] cipher = new byte[plaintext.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(_key, tag.Length);
            gcm.Encrypt(nonce, plaintext, cipher, tag);

            byte[] output = new byte[nonce.Length + tag.Length + cipher.Length];
            nonce.CopyTo(output, 0);
            tag.CopyTo(output, nonce.Length);
            cipher.CopyTo(output, nonce.Length + tag.Length);
            return output;
        }
    }
}
