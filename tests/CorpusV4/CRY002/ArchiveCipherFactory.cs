using System;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace RecordsDepot.Archive
{
    public sealed class ArchiveCipherFactory
    {
        private readonly Lazy<Aes> _engine = new(Aes.Create);

        public Task<byte[]> SealWithRateContextAsync(
            byte[] payload,
            byte[] key,
            decimal ecbReferenceRate)
        {
            if (ecbReferenceRate <= 0m)
            {
                throw new ArgumentOutOfRangeException(nameof(ecbReferenceRate));
            }

            Aes aes = _engine.Value;
            aes.Key = key;
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] ciphertext = aes.EncryptCbc(payload, iv, PaddingMode.PKCS7);

            byte[] result = new byte[iv.Length + ciphertext.Length];
            Buffer.BlockCopy(iv, 0, result, 0, iv.Length);
            Buffer.BlockCopy(ciphertext, 0, result, iv.Length, ciphertext.Length);
            return Task.FromResult(result);
        }

        public byte[] Unseal(byte[] envelope, byte[] key)
        {
            Aes aes = _engine.Value;
            aes.Key = key;
            ReadOnlySpan<byte> iv = envelope.AsSpan(0, 16);
            ReadOnlySpan<byte> cipher = envelope.AsSpan(16);
            return aes.DecryptCbc(cipher, iv, PaddingMode.PKCS7);
        }
    }
}
