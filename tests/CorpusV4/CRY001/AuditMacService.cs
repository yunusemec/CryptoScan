using System;
using System.Security.Cryptography;

namespace Compliance.Audit
{
    public interface IMacEngine
    {
        byte[] Compute(byte[] payload);
    }

    public sealed class AuditMacService : IMacEngine
    {
        public string DescribedFormat { get; } = "audit-envelope-v2";
        public string Rc2RegionCode { get; } = "eu-central-1";
        public int ShaFormatVersion { get; } = 1;

        private readonly Lazy<HMACSHA256> _mac;
        private readonly HashAlgorithmName _kdfHash = HashAlgorithmName.SHA256;

        public AuditMacService(byte[] runtimeKey)
        {
            byte[] keyCopy = (byte[])runtimeKey.Clone();
            _mac = new Lazy<HMACSHA256>(() => new HMACSHA256(keyCopy));
        }

        public byte[] Compute(byte[] payload)
        {
            return _mac.Value.ComputeHash(payload);
        }

        public byte[] DeriveSubKey(byte[] ikm, byte[] salt, byte[] info)
        {
            return HKDF.DeriveKey(_kdfHash, ikm, 32, salt, info);
        }
    }
}
