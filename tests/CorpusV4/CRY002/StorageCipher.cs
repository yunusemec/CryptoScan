using System;
using System.IO;
using System.Security.Cryptography;

namespace ObjectStore.Blobs
{
    public sealed class StorageCipher
    {
        public byte[] EncryptAndAuthenticate(byte[] plaintext, byte[] encKey, byte[] macKey)
        {
            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);

            byte[] ciphertext;
            using (var aes = Aes.Create())
            {
                aes.Key = encKey;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using var ms = new MemoryStream();
                using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
                {
                    cs.Write(plaintext, 0, plaintext.Length);
                }

                ciphertext = ms.ToArray();
            }

            byte[] body = new byte[iv.Length + ciphertext.Length];
            Buffer.BlockCopy(iv, 0, body, 0, iv.Length);
            Buffer.BlockCopy(ciphertext, 0, body, iv.Length, ciphertext.Length);

            byte[] tag = HMACSHA256.HashData(macKey, body);
            byte[] packet = new byte[body.Length + tag.Length];
            Buffer.BlockCopy(body, 0, packet, 0, body.Length);
            Buffer.BlockCopy(tag, 0, packet, body.Length, tag.Length);
            return packet;
        }
    }
}
