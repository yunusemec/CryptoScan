using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.TripleDesEcbCombo
{
    public static class BankFileReader
    {
        public static byte[] ReadRecord(byte[] key, byte[] record)
        {
            // EXPECT: CRY001
            using var tdes = TripleDES.Create();
            tdes.Key = key;
            // EXPECT: CRY002
            return tdes.DecryptEcb(record, PaddingMode.None);
        }
    }
}
