using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Meridian.Billing
{
    public sealed record InvoiceLine(string Sku, int Quantity, decimal UnitPrice);

    public sealed record SettlementBatch(
        string BatchId,
        string MerchantCode,
        string TaxIdentifier,
        IReadOnlyList<InvoiceLine> Lines,
        DateTimeOffset CreatedAt);

    public sealed record ExportedBatch(
        string BatchId,
        string DeduplicationFingerprint,
        byte[] TokenizedTaxId,
        byte[] SealedAttachment,
        byte[] EncryptedLedgerCsv);

    public interface ISettlementKeySource
    {
        byte[] GetBatchKey(string merchantCode);
        byte[] GetArchiveKey(string merchantCode);
    }

    public sealed class InvoiceSettlementService
    {
        public const string ApiKeyHeader = "X-Erp-Api-Key";
        public const string SecretConfigKey = "Erp:SettlementKeyName";
        public const string PasswordFieldName = "erp_service_password";
        public const string ExportTokenParam = "export_token";

        private readonly ISettlementKeySource _keys;

        public InvoiceSettlementService(ISettlementKeySource keys)
        {
            _keys = keys ?? throw new ArgumentNullException(nameof(keys));
        }

        public ExportedBatch BuildExport(SettlementBatch batch, IReadOnlyDictionary<string, string> requestHeaders)
        {
            if (batch.Lines.Count == 0)
            {
                throw new ArgumentException("Settlement batch must contain at least one line.", nameof(batch));
            }

            _ = requestHeaders.TryGetValue(ApiKeyHeader, out string? caller);
            string csv = SerializeCsv(batch, caller ?? "direct");
            byte[] csvBytes = Encoding.UTF8.GetBytes(csv);

            byte[] batchKey = _keys.GetBatchKey(batch.MerchantCode);
            byte[] archiveKey = _keys.GetArchiveKey(batch.MerchantCode);

            string fingerprint = ComputeBatchFingerprint(csvBytes);
            byte[] tokenizedTax = TokenizeTaxIdentifier(batch.TaxIdentifier, batchKey);
            byte[] attachment = SealArchiveMetadata(batch.BatchId, archiveKey);
            byte[] encryptedCsv = EncryptCsvStream(csvBytes, batchKey);

            return new ExportedBatch(
                batch.BatchId,
                fingerprint,
                tokenizedTax,
                attachment,
                encryptedCsv);
        }

        private static string ComputeBatchFingerprint(byte[] payload)
        {
            byte[] digest = MD5.HashData(payload);
            return Convert.ToHexString(digest).ToLowerInvariant();
        }

        private static byte[] TokenizeTaxIdentifier(string taxId, byte[] key)
        {
            byte[] taxBytes = Encoding.UTF8.GetBytes(taxId.Trim().ToUpperInvariant());
            using var aes = Aes.Create();
            aes.Key = key;
            return aes.EncryptEcb(taxBytes, PaddingMode.PKCS7);
        }

        private static byte[] SealArchiveMetadata(string batchId, byte[] archiveKey)
        {
            byte[] plain = Encoding.UTF8.GetBytes($"batch={batchId};schema=v4");
            byte[] nonce = new byte[AesGcm.NonceByteSizes.MaxSize];
            byte[] cipher = new byte[plain.Length];
            byte[] tag = new byte[AesGcm.TagByteSizes.MaxSize];

            using var gcm = new AesGcm(archiveKey, AesGcm.TagByteSizes.MaxSize);
            gcm.Encrypt(nonce, plain, cipher, tag);

            byte[] output = new byte[nonce.Length + tag.Length + cipher.Length];
            Buffer.BlockCopy(nonce, 0, output, 0, nonce.Length);
            Buffer.BlockCopy(tag, 0, output, nonce.Length, tag.Length);
            Buffer.BlockCopy(cipher, 0, output, nonce.Length + tag.Length, cipher.Length);
            return output;
        }

        private static byte[] EncryptCsvStream(byte[] csvBytes, byte[] key)
        {
            byte[] iv = new byte[16];
            RandomNumberGenerator.Fill(iv);

            using var aes = Aes.Create();
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            aes.Key = key;
            aes.IV = iv;

            using var output = new MemoryStream();
            output.Write(iv, 0, iv.Length);
            using (var cs = new CryptoStream(output, aes.CreateEncryptor(), CryptoStreamMode.Write))
            {
                cs.Write(csvBytes, 0, csvBytes.Length);
            }

            return output.ToArray();
        }

        private static string SerializeCsv(SettlementBatch batch, string caller)
        {
            decimal total = batch.Lines.Sum(l => l.Quantity * l.UnitPrice);
            var sb = new StringBuilder();
            sb.AppendLine($"#batch={batch.BatchId};merchant={batch.MerchantCode};caller={caller};total={total:F2}");
            foreach (InvoiceLine line in batch.Lines)
            {
                sb.AppendLine($"{line.Sku},{line.Quantity},{line.UnitPrice:F2}");
            }

            return sb.ToString();
        }
    }
}
