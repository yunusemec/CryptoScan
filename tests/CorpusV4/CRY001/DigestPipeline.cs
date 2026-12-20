using System;
using System.Security.Cryptography;

namespace LedgerCore.Digests
{
    public sealed class DigestPipeline
    {
        private readonly Lazy<HashAlgorithm> _blockHasher;

        public DigestPipeline()
        {
            Func<HashAlgorithm> factory = SHA1.Create;
            _blockHasher = new Lazy<HashAlgorithm>(factory);
        }

        public byte[] HashSegment(byte[] segment)
        {
            return _blockHasher.Value.ComputeHash(segment);
        }

        public byte[] AuthenticateFrame(byte[] frame, byte[] key)
        {
            return ComputeKeyed<HMACMD5>(frame, key);
        }

        private static byte[] ComputeKeyed<TAlgorithm>(byte[] data, byte[] key)
            where TAlgorithm : KeyedHashAlgorithm
        {
            using var alg = (TAlgorithm)Activator.CreateInstance(typeof(TAlgorithm), key)!;
            return alg.ComputeHash(data);
        }
    }
}
