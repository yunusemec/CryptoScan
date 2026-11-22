using System;
using System.Security.Cryptography;
using System.Text;

namespace AdventureWorks.Integrations.Hooks;

public sealed class InboundHookValidator
{
    private readonly byte[] _sharedSecret;

    public InboundHookValidator(byte[] sharedSecret) =>
        _sharedSecret = sharedSecret ?? throw new ArgumentNullException(nameof(sharedSecret));

    public bool IsAuthentic(string body, string signatureHex)
    {
        if (string.IsNullOrEmpty(signatureHex))
            return false;
        // EXPECT: CRY001
        byte[] expected = Sign<HMACMD5>(Encoding.UTF8.GetBytes(body));
        byte[] provided = Convert.FromHexString(signatureHex);
        return CryptographicOperations.FixedTimeEquals(expected, provided);
    }

    private byte[] Sign<TMac>(byte[] data) where TMac : KeyedHashAlgorithm, new()
    {
        using var mac = new TMac { Key = _sharedSecret };
        return mac.ComputeHash(data);
    }
}
