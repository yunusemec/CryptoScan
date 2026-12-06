using System;
using System.Security.Cryptography;
using System.Text;

namespace Northwind.Gateway.DigestAuth;

public sealed partial class ChallengeAuthHandler
{
    public const string AuthTokenHeader = "Authorization";
    public const string NonceParamKey = "nonce";

    public string BuildResponseValue(
        string username,
        string realm,
        string credential,
        string method,
        string uri,
        string serverNonce)
    {
        string a1 = FormatHex(HashSegment(Encoding.UTF8.GetBytes($"{username}:{realm}:{credential}")));
        string a2 = FormatHex(HashSegment(Encoding.UTF8.GetBytes($"{method}:{uri}")));
        byte[] combined = Encoding.UTF8.GetBytes($"{a1}:{serverNonce}:{a2}");
        return FormatHex(HashSegment(combined));
    }
}

public sealed partial class ChallengeAuthHandler
{
    private static byte[] HashSegment(byte[] data) => MD5.HashData(data);

    private static string FormatHex(byte[] bytes) => Convert.ToHexString(bytes).ToLowerInvariant();
}
