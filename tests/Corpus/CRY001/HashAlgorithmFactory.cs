using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry001.HashAlgorithmFactory
{
    public static class HashFactory
    {
        // Algorithm is chosen at runtime by an innocuous name; the weak
        // branches are only visible inside the factory, never at the call site.
        public static HashAlgorithm Create(string profile)
        {
            switch (profile.ToLowerInvariant())
            {
                case "fast":
                    // EXPECT: CRY001
                    return MD5.Create();
                case "compat":
                    // EXPECT: CRY001
                    return SHA1.Create();
                default:
                    return SHA256.Create();
            }
        }
    }

    public sealed class ETagService
    {
        private readonly string _profile;

        public ETagService(string profile) => _profile = profile;

        public string ComputeETag(string body)
        {
            using HashAlgorithm h = HashFactory.Create(_profile);
            return Convert.ToBase64String(h.ComputeHash(Encoding.UTF8.GetBytes(body)));
        }
    }
}
