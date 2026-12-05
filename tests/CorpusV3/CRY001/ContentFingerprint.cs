// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry001.ContentFingerprintNs
{
    /// <summary>
    /// Replacement for the old Md5Fingerprint type. The name of the column ("md5_fingerprint")
    /// was kept for schema compatibility, but values are now SHA-256 based.
    /// </summary>
    public sealed class Md5CompatibleFingerprint
    {
        public const string ColumnName = "md5_fingerprint";

        private readonly byte[] _value;

        private Md5CompatibleFingerprint(byte[] value) => _value = value;

        public static Md5CompatibleFingerprint Of(ReadOnlySpan<byte> content)
        {
            byte[] value = SHA256.HashData(content);
            return new Md5CompatibleFingerprint(value);
        }

        // Legacy rows hold 32 hex chars (MD5 length); new rows hold 64.
        public static bool IsLegacyRow(string stored) => stored.Length == 32;

        public override string ToString() => Convert.ToHexString(_value);
    }
}
