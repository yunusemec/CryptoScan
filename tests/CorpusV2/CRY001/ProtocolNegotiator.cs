// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Proseware.Net.Negotiation;

public enum DigestKind { Md5, Sha1, Sha256, Sha384, Sha512 }

public sealed class ProtocolNegotiator
{
    private static readonly DigestKind[] Preferred = { DigestKind.Sha512, DigestKind.Sha384, DigestKind.Sha256 };

    public DigestKind Negotiate(params DigestKind[] offered)
    {
        foreach (DigestKind candidate in Preferred)
        {
            if (Array.IndexOf(offered, candidate) >= 0)
                return candidate;
        }
        throw new CryptographicException("Peer offered only deprecated digests: " + string.Join(", ", offered));
    }

    public static HashAlgorithmName ToName(DigestKind kind) => kind switch
    {
        DigestKind.Sha256 => HashAlgorithmName.SHA256,
        DigestKind.Sha384 => HashAlgorithmName.SHA384,
        DigestKind.Sha512 => HashAlgorithmName.SHA512,
        DigestKind.Md5 or DigestKind.Sha1 => throw new NotSupportedException($"{kind} is refused by policy."),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    public byte[] Digest(DigestKind kind, byte[] data)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(ToName(kind));
        hash.AppendData(data);
        return hash.GetHashAndReset();
    }
}
