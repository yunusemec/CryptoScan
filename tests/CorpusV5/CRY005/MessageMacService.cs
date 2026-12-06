using System;
using System.Security.Cryptography;

namespace Tailspin.Messaging.Auth;

public sealed class MessageMacService
{
    public byte[] ComputeTag256(byte[] key, ReadOnlySpan<byte> message)
    {
        return HMACSHA256.HashData(key, message);
    }

    public byte[] ComputeTag512(byte[] key, ReadOnlySpan<byte> message)
    {
        return HMACSHA512.HashData(key, message);
    }

    public bool VerifyTag256(byte[] key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> providedTag)
    {
        byte[] computed = HMACSHA256.HashData(key, message);
        return CryptographicOperations.FixedTimeEquals(computed, providedTag);
    }
}
