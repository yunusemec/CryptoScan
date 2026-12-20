using System;
using System.IO;
using System.Security.Cryptography;

namespace PaymentSwitch.Vault
{
    public sealed class CardVault
    {
        public byte[] EncryptPanBlock(byte[] panBytes, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.PKCS7;

            using var ms = new MemoryStream();
            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(panBytes, 0, panBytes.Length);
            }

            return ms.ToArray();
        }
    }
}
