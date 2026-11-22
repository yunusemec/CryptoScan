using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Fabrikam.Vault.Files;

public sealed class VaultOptions
{
    public string RootDirectory { get; set; } = "vault";
    public int Pbkdf2Iterations { get; set; } = 310_000;
}

public sealed record VaultEntry(string OriginalName, string StoredName, long Length);

internal static class VaultKeyDerivation
{
    // EXPECT: CRY003
    private static readonly byte[] VaultSalt = "fabrikam.vault.v1"u8.ToArray();

    public static (byte[] ContentKey, byte[] NameKey) Derive(string passphrase, int iterations)
    {
        byte[] master = Rfc2898DeriveBytes.Pbkdf2(passphrase, VaultSalt, iterations, HashAlgorithmName.SHA256, 64);
        return (master[..32], master[32..]);
    }
}

internal sealed class FileNameCipher
{
    private readonly byte[] _key;

    public FileNameCipher(byte[] key) => _key = key;

    // Deterministic on purpose: the same file name must always map to the same stored name.
    public string Encrypt(string name)
    {
        using Aes aes = Aes.Create();
        aes.Key = _key;
        // EXPECT: CRY002
        byte[] cipher = aes.EncryptEcb(Encoding.UTF8.GetBytes(name), PaddingMode.PKCS7);
        return Convert.ToHexString(cipher).ToLowerInvariant();
    }

    public string Decrypt(string storedName)
    {
        using Aes aes = Aes.Create();
        aes.Key = _key;
        // EXPECT: CRY002
        return Encoding.UTF8.GetString(aes.DecryptEcb(Convert.FromHexString(storedName), PaddingMode.PKCS7));
    }
}

internal sealed class ContentCipher
{
    private const int IvSize = 16;
    private readonly byte[] _key;

    public ContentCipher(byte[] key) => _key = key;

    public async Task EncryptAsync(Stream source, Stream destination, CancellationToken ct)
    {
        using Aes aes = Aes.Create();
        aes.Key = _key;
        aes.GenerateIV();
        await destination.WriteAsync(aes.IV, ct);
        await using var crypto = new CryptoStream(destination, aes.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true);
        await source.CopyToAsync(crypto, ct);
    }

    public async Task DecryptAsync(Stream source, Stream destination, CancellationToken ct)
    {
        byte[] iv = new byte[IvSize];
        await source.ReadExactlyAsync(iv, ct);
        using Aes aes = Aes.Create();
        aes.Key = _key;
        aes.IV = iv;
        await using var crypto = new CryptoStream(source, aes.CreateDecryptor(), CryptoStreamMode.Read, leaveOpen: true);
        await crypto.CopyToAsync(destination, ct);
    }
}

public sealed class FileVaultService
{
    private readonly VaultOptions _options;
    private readonly FileNameCipher _names;
    private readonly ContentCipher _content;

    public FileVaultService(VaultOptions options, string passphrase)
    {
        _options = options;
        var (contentKey, nameKey) = VaultKeyDerivation.Derive(passphrase, options.Pbkdf2Iterations);
        _content = new ContentCipher(contentKey);
        _names = new FileNameCipher(nameKey);
        Directory.CreateDirectory(options.RootDirectory);
    }

    public async Task<VaultEntry> AddAsync(string sourcePath, CancellationToken ct = default)
    {
        string original = Path.GetFileName(sourcePath);
        string stored = _names.Encrypt(original);
        string target = Path.Combine(_options.RootDirectory, stored);
        await using (FileStream input = File.OpenRead(sourcePath))
        await using (FileStream output = File.Create(target))
        {
            await _content.EncryptAsync(input, output, ct);
        }
        return new VaultEntry(original, stored, new FileInfo(target).Length);
    }

    public async Task ExtractAsync(string originalName, string destinationPath, CancellationToken ct = default)
    {
        string stored = Path.Combine(_options.RootDirectory, _names.Encrypt(originalName));
        await using FileStream input = File.OpenRead(stored);
        await using FileStream output = File.Create(destinationPath);
        await _content.DecryptAsync(input, output, ct);
    }

    public IEnumerable<string> List()
    {
        foreach (string path in Directory.EnumerateFiles(_options.RootDirectory))
            yield return _names.Decrypt(Path.GetFileName(path));
    }
}
