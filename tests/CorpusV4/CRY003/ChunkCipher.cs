using System;
using System.IO;
using System.Security.Cryptography;

namespace DataLake.Chunks
{
    public interface IKeyProvider
    {
        byte[] GetChunkKey(string bucketName);
    }

    public sealed class ChunkCipher
    {
        public const string KeyIdMetadata = "kms-key-id";

        private readonly IKeyProvider _keys;

        public ChunkCipher(IKeyProvider keys)
        {
            _keys = keys ?? throw new ArgumentNullException(nameof(keys));
        }

        public byte[] EncryptBlock(string bucketName, byte[] chunk)
        {
            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);

            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = _keys.GetChunkKey(bucketName);
            aes.IV = iv;

            using var output = new MemoryStream();
            output.Write(iv, 0, iv.Length);
            using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(chunk, 0, chunk.Length);
            }

            return output.ToArray();
        }

        public byte[] SealMetadata(string bucketName, ReadOnlySpan<byte> metadata)
        {
            Span<byte> nonce = stackalloc byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] ciphertext = new byte[metadata.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(_keys.GetChunkKey(bucketName), AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, metadata, ciphertext, tag);

            byte[] packet = new byte[nonce.Length + tag.Length + ciphertext.Length];
            nonce.CopyTo(packet);
            tag.CopyTo(packet.AsSpan(nonce.Length));
            ciphertext.CopyTo(packet.AsSpan(nonce.Length + tag.Length));
            return packet;
        }
    }
}
