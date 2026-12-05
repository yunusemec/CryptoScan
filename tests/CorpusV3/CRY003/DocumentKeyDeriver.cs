// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry003.DocumentKeyDeriverNs
{
    public enum DocumentPurpose
    {
        Invoice,
        Contract,
        Payslip,
    }

    /// <summary>
    /// Derives per-purpose subkeys from a master key. The "info" labels are public
    /// domain-separation strings (RFC 5869) and are intentionally constant.
    /// </summary>
    public sealed class DocumentKeyDeriver
    {
        private static readonly byte[] InvoiceInfo = Encoding.ASCII.GetBytes("docs/invoice/v1");
        private static readonly byte[] ContractInfo = Encoding.ASCII.GetBytes("docs/contract/v1");
        private static readonly byte[] PayslipInfo = Encoding.ASCII.GetBytes("docs/payslip/v1");

        private readonly byte[] _masterKey;

        public DocumentKeyDeriver(byte[] masterKey)
        {
            if (masterKey.Length < 32)
                throw new ArgumentException("Master key too short.", nameof(masterKey));
            _masterKey = masterKey;
        }

        public byte[] Derive(DocumentPurpose purpose, ReadOnlySpan<byte> documentSalt)
        {
            byte[] info = purpose switch
            {
                DocumentPurpose.Invoice => InvoiceInfo,
                DocumentPurpose.Contract => ContractInfo,
                DocumentPurpose.Payslip => PayslipInfo,
                _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
            };

            Span<byte> output = stackalloc byte[32];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, _masterKey, output, documentSalt, info);
            return output.ToArray();
        }

        public static byte[] NewDocumentSalt() => RandomNumberGenerator.GetBytes(16);
    }
}
