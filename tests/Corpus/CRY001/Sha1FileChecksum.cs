using System;
using System.IO;
using System.Security.Cryptography;

namespace Corpus.Cry001.Sha1FileChecksum
{
    public static class FileChecksum
    {
        public static string Compute(string path)
        {
            using FileStream stream = File.OpenRead(path);
            // EXPECT: CRY001
            using SHA1 sha = SHA1.Create();
            byte[] hash = sha.ComputeHash(stream);
            return Convert.ToHexString(hash);
        }
    }
}
