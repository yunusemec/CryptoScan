// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry003.CallerKeyWithMagicHeader
{
    public sealed class FileSealer
    {
        // Byte-array literal that is a file-format magic number, not a key or IV.
        private static readonly byte[] MagicHeader = { 0x43, 0x52, 0x50, 0x01 };

        private readonly byte[] _key;

        /// <param name="key">256-bit key from the key-management service.</param>
        public FileSealer(byte[] key)
        {
            if (key is null || key.Length != 32)
            {
                throw new ArgumentException("A 32-byte key is required.", nameof(key));
            }
            _key = key;
        }

        public byte[] Seal(byte[] content)
        {
            using Aes aes = Aes.Create();
            aes.Key = _key;
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            byte[] body = aes.EncryptCbc(content, iv);

            byte[] output = new byte[MagicHeader.Length + iv.Length + body.Length];
            MagicHeader.CopyTo(output, 0);
            iv.CopyTo(output, MagicHeader.Length);
            body.CopyTo(output, MagicHeader.Length + iv.Length);
            return output;
        }
    }
}
