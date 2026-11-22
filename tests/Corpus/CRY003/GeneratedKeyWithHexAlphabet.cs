// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry003.GeneratedKeyWithHexAlphabet
{
    public static class KeyGenerator
    {
        // A 16-char constant string that looks like a key, but is only the
        // alphabet used to render bytes as hex.
        private const string HexAlphabet = "0123456789abcdef";

        public static byte[] NewKey() => RandomNumberGenerator.GetBytes(32);

        public static string ToHex(byte[] keyBytes)
        {
            var sb = new StringBuilder(keyBytes.Length * 2);
            foreach (byte b in keyBytes)
            {
                sb.Append(HexAlphabet[b >> 4]).Append(HexAlphabet[b & 0xF]);
            }
            return sb.ToString();
        }

        public static void Rotate(Aes aes)
        {
            aes.Key = NewKey();
            aes.GenerateIV();
        }
    }
}
