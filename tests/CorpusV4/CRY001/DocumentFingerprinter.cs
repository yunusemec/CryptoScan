using System;
using System.IO;
using System.Security.Cryptography;

namespace ArchiveHub.Documents
{
    public static class DocumentFingerprinter
    {
        public static byte[] ComputeDocumentDigest(this Stream stream, bool highStrength = false)
        {
            HashAlgorithmName alg = highStrength
                ? HashAlgorithmName.SHA512
                : HashAlgorithmName.SHA256;

            using var incremental = IncrementalHash.CreateHash(alg);
            byte[] buffer = new byte[4096];
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                incremental.AppendData(buffer, 0, read);
            }

            return incremental.GetCurrentHash();
        }
    }
}
