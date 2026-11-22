using System;
using System.IO;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace Litware.Queueing.Outbound;

public interface IQueueKeyProvider
{
    Task<byte[]> GetAsync();
}

public sealed class OutboundQueueCipher
{
    private const int BlockBytes = 16;
    private readonly IQueueKeyProvider _keys;
    private readonly byte[] _iv;

    public OutboundQueueCipher(IQueueKeyProvider keys)
    {
        _keys = keys;
        // EXPECT: CRY003
        _iv = new byte[BlockBytes];
    }

    public ReadOnlySpan<byte> CurrentIv => _iv;

    public void ResetIv() => Array.Clear(_iv);

    public async Task<byte[]> SealAsync(byte[] message)
    {
        byte[] key = await _keys.GetAsync().ConfigureAwait(false);
        using Aes aes = Aes.Create();
        aes.Key = key;
        aes.IV = _iv;
        using var buffer = new MemoryStream();
        await using (var crypto = new CryptoStream(buffer, aes.CreateEncryptor(), CryptoStreamMode.Write))
        {
            await crypto.WriteAsync(message).ConfigureAwait(false);
        }
        return buffer.ToArray();
    }
}
