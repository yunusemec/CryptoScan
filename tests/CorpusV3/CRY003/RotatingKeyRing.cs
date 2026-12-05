// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace CorpusV3.Cry003.RotatingKeyRingNs
{
    public sealed class RotatingKeyRing : IDisposable
    {
        public const string PrimaryKeyId = "primary";
        private const int KeyLength = 32;

        private readonly Dictionary<int, byte[]> _retired = new();
        private readonly byte[] _current;
        private int _generation;

        public RotatingKeyRing()
        {
            _current = new byte[KeyLength];
            Rotate();
        }

        public int Generation => _generation;

        public ReadOnlySpan<byte> Current => _current;

        /// <summary>Retires the active key and refills the buffer with fresh CSPRNG output.</summary>
        public void Rotate()
        {
            if (_generation > 0)
                _retired[_generation] = (byte[])_current.Clone();

            RandomNumberGenerator.Fill(_current);
            _generation++;
        }

        public bool TryGetRetired(int generation, out byte[]? key) => _retired.TryGetValue(generation, out key);

        public void Dispose()
        {
            CryptographicOperations.ZeroMemory(_current);
            foreach (var key in _retired.Values)
                CryptographicOperations.ZeroMemory(key);
            _retired.Clear();
        }
    }
}
