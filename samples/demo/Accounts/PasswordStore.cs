using System;
using System.Security.Cryptography;
using System.Text;

namespace DemoShop.Accounts;

// Demo örneği (K-41): eski özet algoritmasıyla parola saklama.
public static class PasswordStore
{
    public static string Hash(string password)
    {
        using var md5 = MD5.Create();
        var digest = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
        return Convert.ToBase64String(digest);
    }

    public static string ResetCode()
    {
        var random = new Random();
        return random.Next(100000, 999999).ToString();
    }
}
