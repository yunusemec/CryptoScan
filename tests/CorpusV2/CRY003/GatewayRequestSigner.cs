using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Northwind.Gateway.Signing;

internal static class SigningMaterial
{
    // EXPECT: CRY003
    internal static readonly byte[] Pepper = { 0x4E, 0x57, 0x2D, 0x67, 0x61, 0x74, 0x65, 0x77, 0x61, 0x79, 0x2D, 0x70, 0x65, 0x70, 0x70, 0x65, 0x72, 0x21 };
}

public sealed record GatewayRequest(string Method, string Path, IReadOnlyDictionary<string, string> Query, long Timestamp);

public static class GatewayRequestExtensions
{
    public static string CanonicalForm(this GatewayRequest request) =>
        string.Join("\n", new[] { request.Method.ToUpperInvariant(), request.Path, request.Timestamp.ToString(CultureInfo.InvariantCulture) }
            .Concat(request.Query
                .OrderBy(q => q.Key, StringComparer.Ordinal)
                .Select(q => $"{q.Key}={Uri.EscapeDataString(q.Value)}")));

    public static string Sign(this GatewayRequest request, byte[] key = null) =>
        Convert.ToBase64String(HMACSHA256.HashData(key ?? SigningMaterial.Pepper, Encoding.UTF8.GetBytes(request.CanonicalForm())));
}

public sealed class GatewayRequestSigner
{
    public IDictionary<string, string> Headers(GatewayRequest request) => new Dictionary<string, string>
    {
        ["X-Gw-Timestamp"] = request.Timestamp.ToString(CultureInfo.InvariantCulture),
        ["X-Gw-Signature"] = request.Sign(),
    };
}
