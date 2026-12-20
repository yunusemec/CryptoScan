using System;
using System.Security.Cryptography;
using System.Text;

namespace Fabrikam.Treasury.Rates;

public enum CentralBankSource
{
    ECB,
    FED,
    BOE
}

public sealed record RateSnapshot(CentralBankSource Source, string Pair, decimal Value);

public sealed class ExchangeRateFeed
{
    public (byte[] Ciphertext, byte[] Iv) CacheSnapshot(RateSnapshot snapshot, byte[] cacheKey)
    {
        string serialized = $"{snapshot.Source}|{snapshot.Pair}|{snapshot.Value:F6}";
        byte[] payload = Encoding.UTF8.GetBytes(serialized);
        byte[] iv = RandomNumberGenerator.GetBytes(16);

        using var aes = Aes.Create();
        aes.Key = cacheKey;
        byte[] ciphertext = aes.EncryptCbc(payload, iv, PaddingMode.PKCS7);
        return (ciphertext, iv);
    }
}
