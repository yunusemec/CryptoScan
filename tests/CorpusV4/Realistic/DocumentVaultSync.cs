using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace VaultSync.Archive
{
    public sealed record VaultSyncConfig(
        string PartnerCode,
        string EncryptionProfile,
        bool IncludeIndexBlock);

    public sealed record SyncManifest(
        string PartnerCode,
        string ContentSha256,
        byte[] SealedPayload,
        byte[]? EncryptedIndex);

    public interface IVaultKeyRing
    {
        byte[] GetPartnerKey(string partnerCode);
        byte[] GetIndexKey(string partnerCode);
    }

    public sealed class PartnerCodec
    {
        public static readonly CipherMode PartnerIndexMode = CipherMode.ECB;

        public byte[] EncryptForPartner(string profile, byte[] content, byte[] partnerKey)
        {
            using SymmetricAlgorithm alg = ResolveAlgorithm(profile);
            alg.Mode = CipherMode.CBC;
            alg.Padding = PaddingMode.PKCS7;
            alg.Key = partnerKey;
            byte[] iv = new byte[alg.BlockSize / 8];
            RandomNumberGenerator.Fill(iv);
            alg.IV = iv;

            using var output = new MemoryStream();
            output.Write(iv, 0, iv.Length);
            using (var cs = new CryptoStream(output, alg.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(content, 0, content.Length);
            }

            return output.ToArray();
        }

        public byte[] EncryptIndexEntry(byte[] indexBlock, byte[] indexKey)
        {
            using var aes = Aes.Create();
            aes.Key = indexKey;
            aes.Mode = PartnerIndexMode;
            aes.Padding = PaddingMode.PKCS7;

            using var ms = new MemoryStream();
            using (var cs = new CryptoStream(ms, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(indexBlock, 0, indexBlock.Length);
            }

            return ms.ToArray();
        }

        private static SymmetricAlgorithm ResolveAlgorithm(string profile) => profile switch
        {
            "modern-aes" => Aes.Create(),
            "partner-compat" => TripleDES.Create(),
            _ => Aes.Create()
        };
    }

    public sealed class DocumentVaultSync
    {
        public const string EncryptionKeyHeader = "X-Vault-Key-Id";
        public const string SyncTokenHeader = "X-Vault-Sync-Token";

        private readonly IVaultKeyRing _keyRing;
        private readonly PartnerCodec _codec;

        public DocumentVaultSync(IVaultKeyRing keyRing, PartnerCodec codec)
        {
            _keyRing = keyRing ?? throw new ArgumentNullException(nameof(keyRing));
            _codec = codec ?? throw new ArgumentNullException(nameof(codec));
        }

        public SyncManifest PrepareSyncPackage(
            VaultSyncConfig config,
            byte[] documentBytes,
            IReadOnlyDictionary<string, string> metadata)
        {
            string sha256 = Convert.ToHexString(SHA256.HashData(documentBytes)).ToLowerInvariant();
            byte[] partnerKey = _keyRing.GetPartnerKey(config.PartnerCode);

            byte[] sealedPayload = config.EncryptionProfile == "gcm-v2"
                ? SealWithAesGcm(documentBytes, partnerKey)
                : _codec.EncryptForPartner(config.EncryptionProfile, documentBytes, partnerKey);

            byte[]? encryptedIndex = null;
            if (config.IncludeIndexBlock)
            {
                string keyTag = metadata.TryGetValue(EncryptionKeyHeader, out string? v) ? v : "default";
                byte[] idxBytes = Encoding.UTF8.GetBytes($"{config.PartnerCode}|{keyTag}|{sha256}");
                encryptedIndex = _codec.EncryptIndexEntry(idxBytes, _keyRing.GetIndexKey(config.PartnerCode));
            }

            return new SyncManifest(config.PartnerCode, sha256, sealedPayload, encryptedIndex);
        }

        private static byte[] SealWithAesGcm(ReadOnlySpan<byte> plaintext, byte[] key)
        {
            byte[] nonce = new byte[AesGcm.NonceByteSizes.MaxSize];
            RandomNumberGenerator.Fill(nonce);

            byte[] cipher = new byte[plaintext.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];
            using var gcm = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, plaintext, cipher, tag);

            byte[] output = new byte[nonce.Length + tag.Length + cipher.Length];
            Buffer.BlockCopy(nonce, 0, output, 0, nonce.Length);
            Buffer.BlockCopy(tag, 0, output, nonce.Length, tag.Length);
            Buffer.BlockCopy(cipher, 0, output, nonce.Length + tag.Length, cipher.Length);
            return output;
        }
    }
}
