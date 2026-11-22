using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Contoso.Partners.Feeds;

public interface IFeedKeySource
{
    ValueTask<byte[]> GetKeyAsync(string partnerId, CancellationToken ct);
}

public sealed partial class PartnerFeedClient
{
    private readonly IFeedKeySource _keys;

    public PartnerFeedClient(IFeedKeySource keys) => _keys = keys;

    public async Task<byte[]> PackAsync(string partnerId, byte[] payload, CancellationToken ct = default)
    {
        byte[] key = await _keys.GetKeyAsync(partnerId, ct).ConfigureAwait(false);
        using SymmetricAlgorithm cipher = CreateCipher(key);
        byte[] iv = RandomNumberGenerator.GetBytes(cipher.BlockSize / 8);
        byte[] body = cipher.EncryptCbc(payload, iv);
        return Frame(iv, body);
    }

    public async Task<byte[]> UnpackAsync(string partnerId, byte[] frame, CancellationToken ct = default)
    {
        byte[] key = await _keys.GetKeyAsync(partnerId, ct).ConfigureAwait(false);
        using SymmetricAlgorithm cipher = CreateCipher(key);
        int ivLength = frame[0];
        return cipher.DecryptCbc(frame.AsSpan(1 + ivLength), frame.AsSpan(1, ivLength));
    }
}

public sealed partial class PartnerFeedClient
{
    private static SymmetricAlgorithm CreateCipher(byte[] key)
    {
        // EXPECT: CRY001
        SymmetricAlgorithm algorithm = TripleDES.Create();
        algorithm.Key = key;
        return algorithm;
    }

    private static byte[] Frame(ReadOnlySpan<byte> iv, ReadOnlySpan<byte> body)
    {
        byte[] framed = new byte[1 + iv.Length + body.Length];
        framed[0] = (byte)iv.Length;
        iv.CopyTo(framed.AsSpan(1));
        body.CopyTo(framed.AsSpan(1 + iv.Length));
        return framed;
    }
}
