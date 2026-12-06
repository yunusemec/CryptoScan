using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

namespace StudioStream.Packaging
{
    public sealed class MediaPackager
    {
        public IEnumerable<byte[]> DigestChunks(IEnumerable<byte[]> chunks, string profileName)
        {
            foreach (byte[] chunk in chunks)
            {
                using HashAlgorithm hasher = CreateHasher(profileName);
                yield return hasher.ComputeHash(chunk);
            }
        }

        public byte[] EncryptManifest(byte[] manifest, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = RandomNumberGenerator.GetBytes(16);

            using var output = new MemoryStream();
            output.Write(aes.IV, 0, aes.IV.Length);
            using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(manifest, 0, manifest.Length);
            }

            return output.ToArray();
        }

        private static HashAlgorithm CreateHasher(string profileName) => profileName switch
        {
            "v2" => SHA256.Create(),
            "v3" => SHA512.Create(),
            _ => SHA384.Create()
        };
    }
}
