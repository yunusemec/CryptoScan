using System;
using System.IO;
using System.Security.Cryptography;

namespace Treasury.Invoices
{
    public enum ExchangeBusMode
    {
        Ecb,
        Fed,
        Boe
    }

    public sealed class InvoiceSealer
    {
        public string ResolveRateSource(ExchangeBusMode source) => source switch
        {
            ExchangeBusMode.Ecb => "https://rates.example.eu/daily",
            ExchangeBusMode.Fed => "https://rates.example.us/daily",
            _ => "https://rates.example.uk/daily"
        };

        public byte[] SealDocument(byte[] documentBytes, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.IV = RandomNumberGenerator.GetBytes(16);

            using var output = new MemoryStream();
            output.Write(aes.IV, 0, aes.IV.Length);
            using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(documentBytes, 0, documentBytes.Length);
            }

            return output.ToArray();
        }
    }
}
