using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry003.ConfigBackupCryptoNs
{
    public static class ConfigBackupCrypto
    {
        public static byte[] Encrypt(string json)
        {
            using var aes = Aes.Create();
            // EXPECT: CRY003
            aes.Key = Encoding.UTF8.GetBytes("Backup#Key!2021-Backup#Key!2021_");
            aes.GenerateIV();
            byte[] cipher = aes.EncryptCbc(Encoding.UTF8.GetBytes(json), aes.IV);
            byte[] output = new byte[aes.IV.Length + cipher.Length];
            aes.IV.CopyTo(output, 0);
            cipher.CopyTo(output, aes.IV.Length);
            return output;
        }
    }
}
