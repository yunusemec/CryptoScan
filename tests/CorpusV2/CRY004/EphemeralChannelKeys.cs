using System;
using System.Security.Cryptography;

namespace Proseware.Realtime.Channels;

public interface IByteSource
{
    void Fill(Span<byte> destination);
}

internal sealed class FastByteSource : IByteSource
{
    private readonly Random _inner = new();

    // EXPECT: CRY004
    public void Fill(Span<byte> destination) => _inner.NextBytes(destination);
}

public sealed class EphemeralChannelKeys
{
    private const int TagSize = 16;
    private readonly IByteSource _source;

    public EphemeralChannelKeys() : this(new FastByteSource()) { }

    internal EphemeralChannelKeys(IByteSource source) => _source = source;

    public byte[] OpenChannel(ReadOnlySpan<byte> firstMessage, out byte[] channelKey)
    {
        Span<byte> key = stackalloc byte[32];
        _source.Fill(key);
        channelKey = key.ToArray();

        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] output = new byte[nonce.Length + TagSize + firstMessage.Length];
        nonce.CopyTo(output, 0);
        using var gcm = new AesGcm(channelKey, TagSize);
        gcm.Encrypt(nonce, firstMessage, output.AsSpan(nonce.Length + TagSize), output.AsSpan(nonce.Length, TagSize));
        return output;
    }
}
