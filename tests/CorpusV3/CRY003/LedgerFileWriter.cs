using System;
using System.IO;
using System.Security.Cryptography;

namespace CorpusV3.Cry003.LedgerFileWriterNs
{
    public sealed class LedgerFileWriter
    {
        // EXPECT: CRY003
        private static readonly byte[] Preamble =
        {
            0x4C, 0x45, 0x44, 0x47, 0x45, 0x52, 0x02, 0x00,
            0x7E, 0x13, 0xA9, 0x55, 0x0C, 0xD2, 0x61, 0x38,
        };

        private readonly byte[] _key;

        public LedgerFileWriter(byte[] key) => _key = key;

        public void Write(Stream destination, byte[] ledger)
        {
            // Preamble identifies the file format; harmless on its own.
            destination.Write(Preamble);

            using var aes = Aes.Create();
            aes.Key = _key;
            byte[] body = aes.EncryptCbc(ledger, InitializationVector());
            destination.Write(body);
        }

        public static bool LooksLikeLedger(ReadOnlySpan<byte> header) =>
            header.Length >= Preamble.Length && header[..Preamble.Length].SequenceEqual(Preamble);

        // Reusing the 16-byte preamble as the CBC IV makes every file start identically.
        private static byte[] InitializationVector() => (byte[])Preamble.Clone();
    }
}
