using System;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Desktop.Settings;

public static class SettingsVault
{
    // EXPECT: CRY003
    private static readonly byte[] Key = Encoding.UTF8.GetBytes("Contoso#Settings#2024#Key!!32byt");

    public static string Protect(string plaintext)
    {
        using Aes aes = Aes.Create();
        aes.Key = Key;
        aes.GenerateIV();
        byte[] cipher = aes.EncryptCbc(Encoding.UTF8.GetBytes(plaintext), aes.IV);
        return Convert.ToBase64String(aes.IV) + ":" + Convert.ToBase64String(cipher);
    }

    public static string Unprotect(string protectedValue)
    {
        string[] parts = protectedValue.Split(':');
        using Aes aes = Aes.Create();
        aes.Key = Key;
        byte[] plain = aes.DecryptCbc(Convert.FromBase64String(parts[1]), Convert.FromBase64String(parts[0]));
        return Encoding.UTF8.GetString(plain);
    }
}
