using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry001.Md5PasswordHash
{
    public static class PasswordHasher
    {
        public static string Hash(string password)
        {
            byte[] input = Encoding.UTF8.GetBytes(password);
            // EXPECT: CRY001
            byte[] digest = MD5.HashData(input);
            return Convert.ToHexString(digest);
        }
    }
}
