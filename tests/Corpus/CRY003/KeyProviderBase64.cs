using System;
using System.Security.Cryptography;

namespace Corpus.Cry003.KeyProviderBase64
{
    internal interface IKeyProvider
    {
        byte[] GetKey();
        byte[] GetIv();
    }

    internal sealed class EmbeddedKeyProvider : IKeyProvider
    {
        // EXPECT: CRY003
        public byte[] GetKey() => Convert.FromBase64String("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=");

        // EXPECT: CRY003
        public byte[] GetIv() => Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
    }

    public sealed class ReportExporter
    {
        private readonly IKeyProvider _keys = new EmbeddedKeyProvider();

        public byte[] Export(byte[] report)
        {
            using Aes aes = Aes.Create();
            aes.Key = _keys.GetKey();
            aes.IV = _keys.GetIv();
            using ICryptoTransform enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(report, 0, report.Length);
        }
    }
}
