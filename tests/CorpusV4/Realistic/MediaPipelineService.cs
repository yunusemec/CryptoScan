using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace FrameWorks.Media
{
    public sealed record AssetIngestOptions(
        int ThumbnailDitherStrength,
        string StorageKeySetting,
        string MacKeySetting);

    public sealed record StoredAssetChunk(
        string AssetId,
        byte[] SealedChunk,
        byte[] IntegrityTag,
        string ContentDigest);

    public interface IAssetKeyResolver
    {
        byte[] GetKey(string settingName);
    }

    public sealed class FrameEffectProcessor
    {
        public byte[] ApplyFilmGrain(byte[] grayscalePixels, int strength)
        {
            byte[] output = (byte[])grayscalePixels.Clone();
            int range = Math.Clamp(strength, 1, 24);
            for (int i = 0; i < output.Length; i++)
            {
                int delta = Random.Shared.Next(-range, range + 1);
                output[i] = (byte)Math.Clamp(output[i] + delta, 0, 255);
            }

            return output;
        }

        public byte[] SynthesizeTestFrame(int width, int height, int fixtureSeed)
        {
            var rng = new Random(fixtureSeed);
            byte[] frame = new byte[width * height];
            rng.NextBytes(frame);
            return frame;
        }
    }

    public sealed class MediaPipelineService
    {
        public const string AuthTokenHeader = "X-Media-Token";
        public const string StorageSecretParam = "storage_secret_name";
        public const string DefaultStorageKeySetting = "Media:StorageKeyId";

        private readonly IAssetKeyResolver _keys;
        private readonly FrameEffectProcessor _effects;
        private readonly AssetIngestOptions _options;

        public MediaPipelineService(
            IAssetKeyResolver keys,
            FrameEffectProcessor effects,
            AssetIngestOptions options)
        {
            _keys = keys ?? throw new ArgumentNullException(nameof(keys));
            _effects = effects ?? throw new ArgumentNullException(nameof(effects));
            _options = options ?? throw new ArgumentNullException(nameof(options));
        }

        public StoredAssetChunk IngestThumbnail(
            string assetId,
            byte[] rawPixels,
            IReadOnlyDictionary<string, string> requestHeaders)
        {
            _ = requestHeaders.TryGetValue(AuthTokenHeader, out string? caller);
            byte[] dithered = _effects.ApplyFilmGrain(rawPixels, _options.ThumbnailDitherStrength);
            byte[] encKey = _keys.GetKey(_options.StorageKeySetting);
            byte[] macKey = _keys.GetKey(_options.MacKeySetting);

            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);

            byte[] sealedChunk = EncryptCbc(dithered, encKey, iv);
            byte[] aad = Encoding.UTF8.GetBytes($"{assetId}:{caller ?? "anon"}");
            byte[] macInput = new byte[aad.Length + sealedChunk.Length];
            Buffer.BlockCopy(aad, 0, macInput, 0, aad.Length);
            Buffer.BlockCopy(sealedChunk, 0, macInput, aad.Length, sealedChunk.Length);

            byte[] tag = HMACSHA256.HashData(macKey, macInput);
            string digest = Convert.ToHexString(SHA256.HashData(dithered)).ToLowerInvariant();
            return new StoredAssetChunk(assetId, sealedChunk, tag, digest);
        }

        private static byte[] EncryptCbc(byte[] plaintext, byte[] key, byte[] iv)
        {
            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = iv;

            using var output = new MemoryStream();
            output.Write(iv, 0, iv.Length);
            using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(plaintext, 0, plaintext.Length);
            }

            return output.ToArray();
        }
    }
}
