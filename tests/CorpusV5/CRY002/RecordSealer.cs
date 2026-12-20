using System;
using System.Security.Cryptography;

namespace Fabrikam.Ledger.Records;

public sealed class RecordSealer
{
    public byte[] UnsealRecord(byte[] key, byte[] ciphertext)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(ciphertext);

        byte[] DecodeBlock(ReadOnlySpan<byte> input)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            return aes.DecryptEcb(input, PaddingMode.PKCS7);
        }

        return DecodeBlock(ciphertext);
    }
}
