using System;
using System.Security.Cryptography;
using Enc = System.Text.Encoding;

namespace Corpus.Cry003.KeyConcatAndZeroIv
{
    public static class SyncPayload
    {
        private const string Prefix = "sync";
        private const string Suffix = "Payload#Key!";

        public static byte[] Protect(string tenant, byte[] payload)
        {
            using Aes aes = Aes.Create();
            // Key = constant parts + tenant id: still predictable/embedded.
            // EXPECT: CRY003
            aes.Key = SHA256.HashData(Enc.UTF8.GetBytes(Prefix + "-" + Suffix + tenant.Length));
            // An all-zero IV is a hardcoded IV too.
            // EXPECT: CRY003
            byte[] iv = new byte[16];
            return aes.EncryptCbc(payload, iv);
        }
    }
}
