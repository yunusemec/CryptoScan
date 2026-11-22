using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry001.MultiLegacyMixed
{
    public static class LegacyArchive
    {
        // EXPECT: CRY003
        private static readonly byte[] ArchiveKey = { 0x10, 0x22, 0x3A, 0x41, 0x5F, 0x60, 0x7B, 0x88 };

        public static byte[] Seal(byte[] data, byte[] iv)
        {
            // EXPECT: CRY001
            using RC2 rc2 = RC2.Create();
            rc2.Key = ArchiveKey;
            rc2.IV = iv;
            using ICryptoTransform enc = rc2.CreateEncryptor();
            byte[] sealedData = enc.TransformFinalBlock(data, 0, data.Length);

            // EXPECT: CRY001
            byte[] tag = SHA1.HashData(sealedData);
            byte[] result = new byte[sealedData.Length + tag.Length];
            Buffer.BlockCopy(sealedData, 0, result, 0, sealedData.Length);
            Buffer.BlockCopy(tag, 0, result, sealedData.Length, tag.Length);
            return result;
        }

        public static bool HeaderLooksValid(string header) =>
            // EXPECT: CRY001
            Convert.ToHexString(MD5.HashData(Encoding.ASCII.GetBytes(header))).StartsWith("00");
    }
}
