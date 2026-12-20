using System;
using System.IO;
using System.Security.Cryptography;

namespace Workforce.Payroll
{
    public interface IRecordCipher
    {
        byte[] Protect(byte[] plaintext, byte[] key, byte[] iv);
    }

    public sealed class BatchRecordCipher : IRecordCipher
    {
        private static SymmetricAlgorithm CreateEngine() => DES.Create();

        public byte[] Protect(byte[] plaintext, byte[] key, byte[] iv)
        {
            using var engine = CreateEngine();
            engine.Mode = CipherMode.CBC;
            engine.Padding = PaddingMode.PKCS7;
            engine.Key = key;
            engine.IV = iv;

            using var buffer = new MemoryStream();
            using (var stream = new CryptoStream(buffer, engine.CreateEncryptor(), CryptoStreamMode.Write))
            {
                stream.Write(plaintext, 0, plaintext.Length);
            }

            return buffer.ToArray();
        }
    }

    public sealed class PayrollBridge
    {
        private readonly IRecordCipher _cipher;

        public PayrollBridge(IRecordCipher cipher)
        {
            _cipher = cipher ?? throw new ArgumentNullException(nameof(cipher));
        }

        public byte[] ExportRow(byte[] serializedRow, byte[] sessionKey)
        {
            byte[] iv = RandomNumberGenerator.GetBytes(8);
            return _cipher.Protect(serializedRow, sessionKey, iv);
        }
    }
}
