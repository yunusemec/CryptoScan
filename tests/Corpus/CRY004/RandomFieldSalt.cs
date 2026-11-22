using System;
using System.Security.Cryptography;

namespace Corpus.Cry004.RandomFieldSalt
{
    public sealed class UserPasswordStore
    {
        // The generator lives in a field; the salt is produced in a helper
        // and only reaches PBKDF2 two calls later.
        private static readonly Random Generator = new Random();

        private static byte[] NewSalt()
        {
            byte[] salt = new byte[16];
            // EXPECT: CRY004
            Generator.NextBytes(salt);
            return salt;
        }

        public (byte[] Salt, byte[] Hash) HashPassword(string password)
        {
            byte[] salt = NewSalt();
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, 210_000, HashAlgorithmName.SHA256, 32);
            return (salt, hash);
        }
    }
}
