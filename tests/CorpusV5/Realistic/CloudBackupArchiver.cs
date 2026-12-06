using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Storage.Backup.Archiver;

public sealed record BackupJob(
    string JobId,
    string VolumeName,
    bool EnableBlockDeduplication,
    bool WriteTapeCompatibilityCopy);

public sealed record ArchivedChunk(
    int SequenceNumber,
    byte[] ContentHash,
    byte[] Ciphertext,
    byte[]? Iv);

public sealed class BackupManifest
{
    public string JobId { get; }
    public string VolumeName { get; }
    public List<ArchivedChunk> Chunks { get; } = new();

    public BackupManifest(string jobId, string volumeName)
    {
        JobId = jobId;
        VolumeName = volumeName;
    }

    public byte[] ComputeIndexDigest()
    {
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hasher.AppendData(Encoding.UTF8.GetBytes($"{JobId}:{VolumeName}"));
        foreach (ArchivedChunk chunk in Chunks)
        {
            hasher.AppendData(BitConverter.GetBytes(chunk.SequenceNumber));
            hasher.AppendData(chunk.ContentHash);
        }

        return hasher.GetHashAndReset();
    }
}

public sealed class CloudBackupArchiver
{
    private const int DefaultChunkSize = 4096;

    public async Task<BackupManifest> ArchiveStreamAsync(
        BackupJob job,
        Stream source,
        byte[] aesKey,
        byte[] tapeKey,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(job);
        ArgumentNullException.ThrowIfNull(source);

        var manifest = new BackupManifest(job.JobId, job.VolumeName);
        byte[] readBuffer = new byte[DefaultChunkSize];
        int sequence = 0;

        while (true)
        {
            int bytesRead = await source.ReadAsync(readBuffer, cancellationToken).ConfigureAwait(false);
            if (bytesRead == 0)
            {
                break;
            }

            byte[] chunkData = new byte[bytesRead];
            Buffer.BlockCopy(readBuffer, 0, chunkData, 0, bytesRead);
            byte[] contentHash = SHA256.HashData(chunkData);

            ArchivedChunk archived = job.WriteTapeCompatibilityCopy
                ? EncryptTapeChunk(sequence, contentHash, chunkData, tapeKey)
                : EncryptCloudChunk(sequence, contentHash, chunkData, aesKey, job.EnableBlockDeduplication);

            manifest.Chunks.Add(archived);
            sequence++;
        }

        return manifest;
    }

    private static ArchivedChunk EncryptTapeChunk(int sequence, byte[] hash, byte[] data, byte[] tapeKey)
    {
        byte[] iv = RandomNumberGenerator.GetBytes(8);
        using var cipher = TripleDES.Create();
        cipher.Mode = CipherMode.CBC;
        cipher.Padding = PaddingMode.PKCS7;
        cipher.Key = tapeKey;
        cipher.IV = iv;

        using ICryptoTransform encryptor = cipher.CreateEncryptor();
        byte[] ciphertext = encryptor.TransformFinalBlock(data, 0, data.Length);
        return new ArchivedChunk(sequence, hash, ciphertext, iv);
    }

    private static ArchivedChunk EncryptCloudChunk(
        int sequence,
        byte[] hash,
        ReadOnlySpan<byte> data,
        byte[] aesKey,
        bool deduplicate)
    {
        using var aes = Aes.Create();
        aes.Key = aesKey;

        if (deduplicate)
        {
            byte[] ciphertext = aes.EncryptEcb(data, PaddingMode.PKCS7);
            return new ArchivedChunk(sequence, hash, ciphertext, null);
        }

        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] cbcCiphertext = aes.EncryptCbc(data, iv, PaddingMode.PKCS7);
        return new ArchivedChunk(sequence, hash, cbcCiphertext, iv);
    }
}
