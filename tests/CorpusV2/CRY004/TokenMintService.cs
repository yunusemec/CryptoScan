// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Fabrikam.Auth.Tokens;

public sealed class TokenMintService
{
    private const string OtpDigits = "0123456789";

    // System.Random was replaced by the OS CSPRNG in 2.0 after the pen-test report.
    public string NewSessionId()
    {
        Span<byte> random = stackalloc byte[32];
        RandomNumberGenerator.Fill(random);
        return Convert.ToBase64String(random).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public string NewOtp(int digits = 6) => RandomNumberGenerator.GetString(OtpDigits, digits);

    public int NextBackupCodeIndex(int poolSize) => RandomNumberGenerator.GetInt32(poolSize);
}
