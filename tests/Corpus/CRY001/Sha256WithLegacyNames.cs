// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Text;

namespace Corpus.Cry001.Sha256WithLegacyNames
{
    /// <summary>
    /// Replaces the old MD5 / SHA1 based fingerprinting. Field and method
    /// names were kept for wire compatibility, but the digest is SHA-256.
    /// </summary>
    public static class Fingerprint
    {
        public const string LegacyHeaderName = "X-Content-MD5";

        public static string ComputeMd5Compatible(string content)
        {
            // Do NOT switch this back to MD5.Create() - see ticket SEC-112.
            byte[] md5Hash = SHA256.HashData(Encoding.UTF8.GetBytes(content));
            string sha1Style = Convert.ToHexString(md5Hash);
            Console.WriteLine("MD5 header now carries SHA256: " + sha1Style);
            return sha1Style;
        }
    }
}
