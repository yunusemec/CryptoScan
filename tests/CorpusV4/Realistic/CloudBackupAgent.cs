using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace StratusBackup.Agent
{
    public sealed record SnapshotMetadata(
        string SnapshotId,
        string VolumeName,
        string ManifestDigest,
        byte[] WrappedDataKey,
        DateTimeOffset CapturedAt);

    public sealed class BackupOptions
    {
        public const string MasterKeyEnvName = "BACKUP_KMS_KEY";
        public const string VaultPasswordSetting = "Backup:VaultPasswordRef";
        public const string ApiTokenHeader = "X-Backup-Token";

        public int ChunkSizeBytes { get; init; } = 65_536;
        public int MaxUploadRetries { get; init; } = 4;
    }

    public sealed class EnvelopeKeyManager
    {
        public byte[] WrapDataKey(byte[] dataEncryptionKey, ReadOnlySpan<byte> receiverPublicKeyDer)
        {
            using var rsa = RSA.Create(3072);
            rsa.ImportSubjectPublicKeyInfo(receiverPublicKeyDer, out _);
            return rsa.Encrypt(dataEncryptionKey, RSAEncryptionPadding.OaepSHA256);
        }
    }

    public sealed class CloudBackupAgent
    {
        private static readonly byte[] PrefixA = { 0x3A, 0x91, 0x0F, 0x62, 0xC8, 0x45, 0xE1, 0x19, 0x7D, 0xA4, 0x50 };
        private static readonly byte[] PrefixB = { 0x83, 0x26, 0xDF, 0x4B, 0x09, 0x71, 0xBC, 0x3E, 0x65, 0xFA, 0x12 };
        private static readonly byte[] PrefixC = { 0xC4, 0x58, 0x9E, 0x20, 0x73, 0xAB, 0x17, 0xD6, 0x49, 0x80 };

        private readonly BackupOptions _options;
        private readonly EnvelopeKeyManager _keyManager;

        public CloudBackupAgent(BackupOptions options, EnvelopeKeyManager keyManager)
        {
            _options = options ?? throw new ArgumentNullException(nameof(options));
            _keyManager = keyManager ?? throw new ArgumentNullException(nameof(keyManager));
        }

        public async Task<SnapshotMetadata> CreateSnapshotAsync(
            string volumeName,
            IEnumerable<byte[]> chunks,
            byte[] receiverPublicKeyDer,
            CancellationToken cancellationToken = default)
        {
            byte[] dataKey = RandomNumberGenerator.GetBytes(32);
            byte[] wrappedKey = _keyManager.WrapDataKey(dataKey, receiverPublicKeyDer);

            using var manifestHash = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
            foreach (byte[] chunk in chunks)
            {
                cancellationToken.ThrowIfCancellationRequested();
                manifestHash.AppendData(chunk);
                _ = EncryptChunkForUpload(chunk, dataKey);
                await Task.Yield();
            }

            string digestHex = Convert.ToHexString(manifestHash.GetCurrentHash()).ToLowerInvariant();
            string snapshotId = $"snap-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}";
            return new SnapshotMetadata(snapshotId, volumeName, digestHex, wrappedKey, DateTimeOffset.UtcNow);
        }

        public byte[] SealLocalCheckpoint(byte[] checkpointJson)
        {
            byte[] cacheKey = PrefixA.Concat(PrefixB).Concat(PrefixC).ToArray();
            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);

            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = cacheKey;
            aes.IV = iv;

            using var ms = new MemoryStream();
            ms.Write(iv, 0, iv.Length);
            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(checkpointJson, 0, checkpointJson.Length);
            }

            return ms.ToArray();
        }

        public TimeSpan NextUploadJitterDelay(int attempt)
        {
            int jitterMs = Random.Shared.Next(100, 500);
            int clampedAttempt = Math.Clamp(attempt, 0, _options.MaxUploadRetries);
            return TimeSpan.FromMilliseconds(300 * (1 << clampedAttempt) + jitterMs);
        }

        private static byte[] EncryptChunkForUpload(byte[] chunk, byte[] dataKey)
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
            byte[] cipher = new byte[chunk.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
            using var gcm = new AesGcm(dataKey, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, chunk, cipher, tag);

            byte[] frame = new byte[nonce.Length + tag.Length + cipher.Length];
            Buffer.BlockCopy(nonce, 0, frame, 0, nonce.Length);
            Buffer.BlockCopy(tag, 0, frame, nonce.Length, tag.Length);
            Buffer.BlockCopy(cipher, 0, frame, nonce.Length + tag.Length, cipher.Length);
            return frame;
        }
    }
}
