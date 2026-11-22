using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry003.Pbkdf2HardcodedPasswordAndSalt
{
    public static class BackupKeyDerivation
    {
        // EXPECT: CRY003
        private static readonly byte[] Salt = Encoding.ASCII.GetBytes("backup-salt-v1");

        public static byte[] DeriveBackupKey()
        {
            // PBKDF2 looks "proper", but both inputs are compile-time constants,
            // so the derived key is effectively hardcoded.
            // EXPECT: CRY003
            return Rfc2898DeriveBytes.Pbkdf2("S3cr3t-B4ckup", Salt, 100_000, HashAlgorithmName.SHA256, 32);
        }

        public static byte[] EncryptBackup(byte[] data, byte[] iv)
        {
            using Aes aes = Aes.Create();
            aes.Key = DeriveBackupKey();
            return aes.EncryptCbc(data, iv);
        }
    }
}
