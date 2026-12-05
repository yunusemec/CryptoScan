using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry002.ReportEncryptionNs
{
    public sealed record ReportEncryptionOptions
    {
        public int KeySizeBits { get; init; } = 256;
        public PaddingMode Padding { get; init; } = PaddingMode.PKCS7;
        // EXPECT: CRY002
        public CipherMode Mode { get; init; } = CipherMode.ECB;
    }

    public interface IReportKeyProvider
    {
        byte[] CurrentKey { get; }
    }

    public sealed class ReportEncryptor
    {
        private readonly ReportEncryptionOptions _options;
        private readonly IReportKeyProvider _keys;

        public ReportEncryptor(ReportEncryptionOptions options, IReportKeyProvider keys)
        {
            _options = options;
            _keys = keys;
        }

        public byte[] Encrypt(byte[] csv)
        {
            using var aes = Aes.Create();
            aes.KeySize = _options.KeySizeBits;
            aes.Key = _keys.CurrentKey;
            aes.Mode = _options.Mode;
            aes.Padding = _options.Padding;
            aes.GenerateIV();

            using var enc = aes.CreateEncryptor();
            byte[] body = enc.TransformFinalBlock(csv, 0, csv.Length);
            byte[] output = new byte[aes.IV.Length + body.Length];
            Buffer.BlockCopy(aes.IV, 0, output, 0, aes.IV.Length);
            Buffer.BlockCopy(body, 0, output, aes.IV.Length, body.Length);
            return output;
        }
    }
}
