using System;
using System.Security.Cryptography;

namespace Corpus.Cry001.DesViaBaseTypedField
{
    public sealed class TicketProtector : IDisposable
    {
        // Created in a field initializer and typed as the abstract base class;
        // the methods below only ever see SymmetricAlgorithm.
        // EXPECT: CRY001
        private readonly SymmetricAlgorithm _algorithm = DES.Create();

        public TicketProtector(byte[] key, byte[] iv)
        {
            _algorithm.Key = key;
            _algorithm.IV = iv;
        }

        public byte[] Protect(byte[] data)
        {
            using ICryptoTransform enc = _algorithm.CreateEncryptor();
            return enc.TransformFinalBlock(data, 0, data.Length);
        }

        public void Dispose() => _algorithm.Dispose();
    }
}
