using System;
using System.IO;
using System.Security.Cryptography;

namespace ColdVault.Tape
{
    public interface IKeyVault
    {
        byte[] GetActiveKey(string profileId);
    }

    public sealed class TapeArchiver
    {
        private readonly IKeyVault _vault;

        public TapeArchiver(IKeyVault vault)
        {
            _vault = vault ?? throw new ArgumentNullException(nameof(vault));
        }

        public byte[] SealBlock(string profileId, string formatCode, byte[] payload)
        {
            using SymmetricAlgorithm cipher = SelectCipher(formatCode);
            cipher.Mode = CipherMode.CBC;
            cipher.Padding = PaddingMode.PKCS7;
            cipher.Key = _vault.GetActiveKey(profileId);
            cipher.IV = RandomNumberGenerator.GetBytes(cipher.BlockSize / 8);

            using var output = new MemoryStream();
            output.Write(cipher.IV, 0, cipher.IV.Length);
            using (var cs = new CryptoStream(output, cipher.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(payload, 0, payload.Length);
            }

            return output.ToArray();
        }

        private static SymmetricAlgorithm SelectCipher(string formatCode) => formatCode switch
        {
            "lto-standard" => Aes.Create(),
            "lto-compat" => TripleDES.Create(),
            _ => Aes.Create()
        };
    }
}
