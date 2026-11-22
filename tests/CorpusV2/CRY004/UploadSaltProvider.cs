using System;
using System.Security.Cryptography;
using System.Text;

namespace Litware.Uploads.Hashing;

public class EntropySource : Random
{
    public EntropySource() : base(Environment.TickCount) { }

    public EntropySource(int seed) : base(seed) { }
}

public sealed class UploadSaltProvider
{
    private readonly EntropySource _entropy;

    public UploadSaltProvider(EntropySource entropy) => _entropy = entropy;

    public byte[] NewSalt(int size = 16)
    {
        byte[] salt = new byte[size];
        // EXPECT: CRY004
        _entropy.NextBytes(salt);
        return salt;
    }

    public string HashUploadToken(string token, byte[] salt) =>
        Convert.ToHexString(Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(token), salt, 100_000, HashAlgorithmName.SHA256, 32));
}
