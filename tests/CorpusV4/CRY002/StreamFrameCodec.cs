using System;
using System.IO;
using System.Security.Cryptography;

namespace SignalMesh.Codec
{
    public sealed class StreamFrameCodec
    {
        public byte[] EncodeFrame(byte[] frameData, byte[] key, string wireFormat)
        {
            static CipherMode ResolveMode(string format) => format switch
            {
                "standard" => CipherMode.CBC,
                "compact" => CipherMode.ECB,
                _ => CipherMode.CBC
            };

            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = ResolveMode(wireFormat);
            aes.Padding = PaddingMode.PKCS7;
            if (aes.Mode == CipherMode.CBC)
            {
                aes.IV = RandomNumberGenerator.GetBytes(16);
            }

            using var output = new MemoryStream();
            if (aes.Mode == CipherMode.CBC)
            {
                output.Write(aes.IV, 0, aes.IV.Length);
            }

            using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(frameData, 0, frameData.Length);
            }

            return output.ToArray();
        }
    }
}
