using System;
using System.IO;
using System.Security.Cryptography;

namespace PacketBridge.Transport
{
    public interface IBlockMaterialSource
    {
        void Populate(Span<byte> destination);
    }

    public sealed class FastBlockMaterialSource : IBlockMaterialSource
    {
        private readonly Random _rng = new();

        public void Populate(Span<byte> destination)
        {
            _rng.NextBytes(destination);
        }
    }

    public sealed class EnvelopeIvProvider
    {
        private readonly IBlockMaterialSource _materialSource;

        public EnvelopeIvProvider(IBlockMaterialSource materialSource)
        {
            _materialSource = materialSource ?? throw new ArgumentNullException(nameof(materialSource));
        }

        public byte[] SealPayload(byte[] payload, byte[] key)
        {
            byte[] header = new byte[16];
            _materialSource.Populate(header);

            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = header;

            using var output = new MemoryStream();
            output.Write(header, 0, header.Length);
            using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(payload, 0, payload.Length);
            }

            return output.ToArray();
        }
    }
}
