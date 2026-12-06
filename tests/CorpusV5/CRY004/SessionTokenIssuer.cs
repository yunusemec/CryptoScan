using System;
using System.Security.Cryptography;

namespace Adventure.Tokens.Issuance;

public sealed class SessionTokenIssuer
{
    public string IssueSessionIdentifier()
    {
        byte[] raw = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public string IssueOneTimePasscode()
    {
        int digits = RandomNumberGenerator.GetInt32(100_000, 1_000_000);
        return digits.ToString("D6");
    }

    public byte[] CreatePasswordSalt()
    {
        return RandomNumberGenerator.GetBytes(16);
    }
}
