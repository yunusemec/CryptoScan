using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Woodgrove.Identity.Tokens;

public enum SigningAlgorithm { HS256, HS1, RS256 }

public sealed class TokenOptions
{
    public string Issuer { get; set; } = "https://id.woodgrove.example";
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromMinutes(15);
    public SigningAlgorithm Algorithm { get; set; } = SigningAlgorithm.HS256;
    public byte[] SharedKey { get; set; }
    public X509Certificate2 SigningCertificate { get; set; }
}

public sealed record TokenRequest(string Subject, string Audience, IReadOnlyDictionary<string, string> Claims);

internal static class Base64Url
{
    public static string Encode(ReadOnlySpan<byte> data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string text)
    {
        string s = text.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(s.PadRight(s.Length + (4 - s.Length % 4) % 4, '='));
    }
}

internal sealed class TokenIdGenerator
{
    private readonly Random _random = new();

    public string Next()
    {
        Span<byte> id = stackalloc byte[12];
        // EXPECT: CRY004
        _random.NextBytes(id);
        return Base64Url.Encode(id);
    }
}

internal sealed class TokenSigner
{
    private readonly TokenOptions _options;

    public TokenSigner(TokenOptions options) => _options = options;

    public string HeaderName => _options.Algorithm.ToString();

    public byte[] Sign(byte[] data) => _options.Algorithm switch
    {
        SigningAlgorithm.HS256 => HMACSHA256.HashData(_options.SharedKey, data),
        // EXPECT: CRY001
        SigningAlgorithm.HS1 => HMACSHA1.HashData(_options.SharedKey, data),
        SigningAlgorithm.RS256 => SignWithCertificate(data),
        _ => throw new NotSupportedException(_options.Algorithm.ToString()),
    };

    private byte[] SignWithCertificate(byte[] data)
    {
        // EXPECT: CRY005
        using RSA rsa = _options.SigningCertificate.GetRSAPrivateKey()
            ?? throw new InvalidOperationException("Signing certificate has no RSA private key.");
        return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }
}

public sealed class AccessTokenFactory
{
    private readonly TokenOptions _options;
    private readonly TokenSigner _signer;
    private readonly TokenIdGenerator _ids = new();
    private readonly TimeProvider _clock;

    public AccessTokenFactory(TokenOptions options, TimeProvider clock = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _signer = new TokenSigner(options);
        _clock = clock ?? TimeProvider.System;
    }

    public string Create(TokenRequest request)
    {
        DateTimeOffset now = _clock.GetUtcNow();
        var header = new Dictionary<string, string> { ["alg"] = _signer.HeaderName, ["typ"] = "JWT" };
        var payload = new Dictionary<string, object>
        {
            ["iss"] = _options.Issuer,
            ["sub"] = request.Subject,
            ["aud"] = request.Audience,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.Add(_options.Lifetime).ToUnixTimeSeconds(),
            ["jti"] = _ids.Next(),
        };
        foreach (var (key, value) in request.Claims ?? new Dictionary<string, string>())
            payload.TryAdd(key, value);

        string signingInput = Encode(header) + "." + Encode(payload);
        return signingInput + "." + Base64Url.Encode(_signer.Sign(Encoding.ASCII.GetBytes(signingInput)));
    }

    public bool Validate(string token, out IReadOnlyDictionary<string, JsonElement> claims)
    {
        claims = null;
        string[] parts = token.Split('.');
        if (parts.Length != 3)
            return false;

        byte[] expected = _signer.Sign(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]));
        if (!CryptographicOperations.FixedTimeEquals(expected, Base64Url.Decode(parts[2])))
            return false;

        var parsed = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(Base64Url.Decode(parts[1]));
        if (parsed is null || !parsed.TryGetValue("exp", out JsonElement exp) || exp.GetInt64() < _clock.GetUtcNow().ToUnixTimeSeconds())
            return false;

        claims = parsed;
        return true;
    }

    private static string Encode<T>(T value) => Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(value));
}
