// EXPECT: NONE
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry001.ReleaseManifestSignerNs
{
    public interface IManifestKeyStore
    {
        byte[] GetSigningKey(string releaseChannel);
    }

    public sealed class ReleaseManifestSigner
    {
        private readonly IManifestKeyStore _keys;

        public ReleaseManifestSigner(IManifestKeyStore keys) => _keys = keys;

        public string Sign(string channel, string manifestJson)
        {
            byte[] key = _keys.GetSigningKey(channel);
            using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA384, key);
            hmac.AppendData(Encoding.UTF8.GetBytes(channel));
            hmac.AppendData(Encoding.UTF8.GetBytes(manifestJson));
            return Convert.ToBase64String(hmac.GetHashAndReset());
        }

        public static string ArtifactDigest(Stream artifact)
        {
            using var sha = SHA512.Create();
            return Convert.ToHexString(sha.ComputeHash(artifact));
        }
    }
}
