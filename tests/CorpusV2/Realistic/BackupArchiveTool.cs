using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Northwind.Ops.Backup;

public sealed class BackupOptions
{
    public string SourceDirectory { get; set; }
    public string TargetDirectory { get; set; }
    public string Cipher { get; set; } = "aes";
    public int RetentionCount { get; set; } = 7;
}

public sealed record BackupManifest(string ArchivePath, string Cipher, int FileCount, long Bytes, DateTimeOffset CreatedAt);

public interface IBackupKeyStore
{
    byte[] GetKey(string cipher, int keySizeBits);
}

internal static class CipherCatalog
{
    public static SymmetricAlgorithm Create(string name) => name.ToLowerInvariant() switch
    {
        "aes" => Aes.Create(),
        // EXPECT: CRY001
        "des" => DES.Create(),
        // EXPECT: CRY001
        "rc2" => RC2.Create(),
        _ => throw new NotSupportedException($"Unknown cipher '{name}'."),
    };
}

internal sealed class ArchiveEncryptor
{
    private readonly IBackupKeyStore _keys;

    public ArchiveEncryptor(IBackupKeyStore keys) => _keys = keys;

    public async Task EncryptAsync(string cipherName, Stream plain, Stream output, CancellationToken ct)
    {
        using SymmetricAlgorithm cipher = CipherCatalog.Create(cipherName);
        cipher.Key = _keys.GetKey(cipherName, cipher.KeySize);
        // EXPECT: CRY003
        byte[] iv = new byte[cipher.BlockSize / 8];
        cipher.IV = iv;
        output.WriteByte((byte)iv.Length);
        await output.WriteAsync(iv, ct);
        await using var crypto = new CryptoStream(output, cipher.CreateEncryptor(), CryptoStreamMode.Write, leaveOpen: true);
        await plain.CopyToAsync(crypto, ct);
    }
}

internal sealed class RetentionPolicy
{
    private readonly int _keep;

    public RetentionPolicy(int keep) => _keep = Math.Max(1, keep);

    public IEnumerable<FileInfo> Expired(DirectoryInfo directory)
    {
        var archives = new List<FileInfo>(directory.GetFiles("backup-*.bak"));
        archives.Sort((a, b) => b.CreationTimeUtc.CompareTo(a.CreationTimeUtc));
        for (int i = _keep; i < archives.Count; i++)
            yield return archives[i];
    }
}

public sealed class BackupArchiveTool
{
    private readonly BackupOptions _options;
    private readonly ArchiveEncryptor _encryptor;
    private readonly RetentionPolicy _retention;

    public BackupArchiveTool(BackupOptions options, IBackupKeyStore keys)
    {
        _options = options;
        _encryptor = new ArchiveEncryptor(keys);
        _retention = new RetentionPolicy(options.RetentionCount);
    }

    public async Task<BackupManifest> RunAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(_options.TargetDirectory);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        string archivePath = Path.Combine(_options.TargetDirectory, $"backup-{now:yyyyMMdd-HHmmss}.bak");

        using var zipped = new MemoryStream();
        int count = 0;
        using (var zip = new ZipArchive(zipped, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (string file in Directory.EnumerateFiles(_options.SourceDirectory, "*", SearchOption.AllDirectories))
            {
                ct.ThrowIfCancellationRequested();
                zip.CreateEntryFromFile(file, Path.GetRelativePath(_options.SourceDirectory, file), CompressionLevel.Optimal);
                count++;
            }
        }

        zipped.Position = 0;
        await using (FileStream output = File.Create(archivePath))
        {
            await _encryptor.EncryptAsync(_options.Cipher, zipped, output, ct);
        }

        foreach (FileInfo old in _retention.Expired(new DirectoryInfo(_options.TargetDirectory)))
            old.Delete();

        return new BackupManifest(archivePath, _options.Cipher, count, new FileInfo(archivePath).Length, now);
    }
}
