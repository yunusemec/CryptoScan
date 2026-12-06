using System;
using System.IO;
using System.Security.Cryptography;

namespace MultiTenant.Security
{
    public sealed record CipherProfile(CipherMode Mode, PaddingMode Padding);

    public sealed class TenantCipherOptions
    {
        public static readonly CipherMode DefaultBlockMode = CipherMode.ECB;

        private CipherProfile _profile = new(DefaultBlockMode, PaddingMode.PKCS7);

        public TenantCipherOptions WithPadding(PaddingMode padding)
        {
            _profile = _profile with { Padding = padding };
            return this;
        }

        public byte[] TransformPayload(byte[] data, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = _profile.Mode;
            aes.Padding = _profile.Padding;

            using var output = new MemoryStream();
            using (var stream = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                stream.Write(data, 0, data.Length);
            }

            return output.ToArray();
        }
    }
}
