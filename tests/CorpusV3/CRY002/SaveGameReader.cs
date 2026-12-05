using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Cry002.SaveGameReaderNs
{
    public sealed class SaveGameReader
    {
        private const int BlockSize = 16;
        private readonly Aes _aes;

        public SaveGameReader(byte[] key)
        {
            _aes = Aes.Create();
            _aes.Key = key;
        }

        public async Task<byte[]> ReadAsync(Stream source, CancellationToken ct = default)
        {
            using var buffer = new MemoryStream();
            await source.CopyToAsync(buffer, ct).ConfigureAwait(false);
            byte[] encrypted = buffer.ToArray();
            byte[] plain = new byte[encrypted.Length];

            int DecryptChunk(int offset, int length)
            {
                ReadOnlySpan<byte> chunk = encrypted.AsSpan(offset, length);
                Span<byte> target = plain.AsSpan(offset);
                // EXPECT: CRY002
                return _aes.DecryptEcb(chunk, target, PaddingMode.None);
            }

            int total = 0;
            for (int offset = 0; offset < encrypted.Length; offset += BlockSize * 64)
            {
                int len = Math.Min(BlockSize * 64, encrypted.Length - offset);
                total += DecryptChunk(offset, len);
            }

            return plain.AsSpan(0, total).ToArray();
        }
    }
}
