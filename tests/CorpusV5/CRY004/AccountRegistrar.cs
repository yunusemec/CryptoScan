using System;
using System.Security.Cryptography;
using System.Text;

namespace Adventure.Accounts.Registration;

public sealed record StoredCredential(string AccountName, byte[] Material, byte[] Verifier);

public sealed class AccountRegistrar
{
    public StoredCredential Register(string accountName, string passphrase)
    {
        byte[] CreateBlock()
        {
            var source = new Random();
            byte[] block = new byte[16];
            source.NextBytes(block);
            return block;
        }

        byte[] material = CreateBlock();
        byte[] input = Encoding.UTF8.GetBytes(passphrase);
        byte[] verifier = Rfc2898DeriveBytes.Pbkdf2(
            input,
            material,
            150_000,
            HashAlgorithmName.SHA256,
            32);

        return new StoredCredential(accountName, material, verifier);
    }
}
