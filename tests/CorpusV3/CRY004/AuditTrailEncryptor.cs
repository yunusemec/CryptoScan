using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry004.AuditTrailEncryptorNs
{
    /// <summary>Cheap PRNG shared by the logging pipeline.</summary>
    public sealed class PipelineRandom : Random
    {
        public PipelineRandom() : base() { }

        public bool Chance(double probability) => NextDouble() < probability;
    }

    public sealed class AuditTrailEncryptor
    {
        private readonly PipelineRandom _random;
        private readonly byte[] _key;

        public event Action<string>? Sampled;

        public AuditTrailEncryptor(byte[] key, PipelineRandom random)
        {
            _key = key;
            _random = random;
        }

        public byte[] Encrypt(string entry, ReadOnlySpan<byte> utf8Entry)
        {
            if (_random.Chance(0.01))
                Sampled?.Invoke(entry);

            Span<byte> iv = stackalloc byte[16];
            // EXPECT: CRY004
            _random.NextBytes(iv);

            using var aes = Aes.Create();
            aes.Key = _key;
            byte[] body = aes.EncryptCbc(utf8Entry, iv);
            byte[] output = new byte[16 + body.Length];
            iv.CopyTo(output);
            body.CopyTo(output.AsSpan(16));
            return output;
        }
    }
}
