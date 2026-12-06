using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace MediaRelay.Frames
{
    public interface IKeyRing
    {
        byte[] ResolveKey(string channelId);
    }

    public sealed class FrameEncryptor
    {
        private readonly IKeyRing _keyRing;

        public FrameEncryptor(IKeyRing keyRing)
        {
            _keyRing = keyRing ?? throw new ArgumentNullException(nameof(keyRing));
        }

        public async Task<byte[]> EncryptFrameAsync(
            string channelId,
            byte[] payload,
            CancellationToken cancellationToken = default)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = _keyRing.ResolveKey(channelId);
            byte[] iv = new byte[16];
            aes.IV = iv;

            using var output = new MemoryStream();
            await using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                await cs.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
            }

            return output.ToArray();
        }
    }
}
