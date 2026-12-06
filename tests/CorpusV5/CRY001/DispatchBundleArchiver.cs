using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Northwind.Logistics.Dispatch;

public sealed record DespatchRecord(string BatchId, string ReleaseCandidate, byte[] Payload);

public sealed class DispatchBundleArchiver
{
    public const string ReleaseCandidateTag = "rc2";

    public (byte[] Ciphertext, byte[] Iv, byte[] Digest) SealBatch(
        IEnumerable<DespatchRecord> records,
        byte[] encryptionKey)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var aes = Aes.Create();
        aes.Key = encryptionKey;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        byte[] iv = RandomNumberGenerator.GetBytes(16);
        byte[] combined = Array.Empty<byte>();

        foreach (DespatchRecord record in records)
        {
            byte[] idBytes = Encoding.UTF8.GetBytes($"{record.BatchId}:{record.ReleaseCandidate}");
            hash.AppendData(idBytes);
            hash.AppendData(record.Payload);
            combined = record.Payload;
        }

        byte[] ciphertext = aes.EncryptCbc(combined, iv, PaddingMode.PKCS7);
        return (ciphertext, iv, hash.GetHashAndReset());
    }
}
