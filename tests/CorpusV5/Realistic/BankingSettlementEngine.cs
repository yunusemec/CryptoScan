using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Clearing.Banking.Settlement;

public sealed record TransferInstruction(
    string ReferenceId,
    string SourceIban,
    string DestinationIban,
    decimal Amount,
    string Currency);

public sealed record SettlementBatch(
    string BatchNumber,
    DateOnly ValueDate,
    IReadOnlyList<TransferInstruction> Transfers);

public sealed record SealedSettlementFile(
    string BatchNumber,
    byte[] EncryptedPayload,
    byte[] BatchSignature,
    byte[] VerificationKey);

public interface IHsmKeyProvider
{
    Task<byte[]> FetchBatchEncryptionKeyAsync(string keyAlias, CancellationToken cancellationToken);
}

public sealed class BatchCipherSettings
{
    public string KeyAlias { get; init; } = "clearing-batch-active";
    public CipherMode BlockMode { get; init; } = CipherMode.ECB;
    public PaddingMode Padding { get; init; } = PaddingMode.PKCS7;
}

public sealed class BankingSettlementEngine
{
    private readonly IHsmKeyProvider _hsm;
    private readonly BatchCipherSettings _settings;

    public BankingSettlementEngine(IHsmKeyProvider hsm, BatchCipherSettings settings)
    {
        _hsm = hsm ?? throw new ArgumentNullException(nameof(hsm));
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
    }

    public async Task<SealedSettlementFile> ExportSettlementBatchAsync(
        SettlementBatch batch,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(batch);

        byte[] serialized = FormatBatchLines(batch);
        byte[] key = await _hsm
            .FetchBatchEncryptionKeyAsync(_settings.KeyAlias, cancellationToken)
            .ConfigureAwait(false);

        byte[] encrypted = EncryptPayload(key, serialized);
        (byte[] signature, byte[] publicKey) = SignSettlementSummary(batch, encrypted);

        return new SealedSettlementFile(batch.BatchNumber, encrypted, signature, publicKey);
    }

    private byte[] EncryptPayload(byte[] key, byte[] plaintext)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = _settings.BlockMode;
        aes.Padding = _settings.Padding;

        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
    }

    private static (byte[] Signature, byte[] PublicKey) SignSettlementSummary(
        SettlementBatch batch,
        byte[] encryptedPayload)
    {
        decimal total = batch.Transfers.Sum(t => t.Amount);
        byte[] payloadDigest = SHA256.HashData(encryptedPayload);
        string summary = string.Create(
            CultureInfo.InvariantCulture,
            $"{batch.BatchNumber}|{batch.ValueDate:yyyy-MM-dd}|{batch.Transfers.Count}|{total:F2}|{Convert.ToHexString(payloadDigest)}");

        using var rsa = RSA.Create(2048);
        byte[] signature = rsa.SignData(
            Encoding.UTF8.GetBytes(summary),
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pss);

        return (signature, rsa.ExportSubjectPublicKeyInfo());
    }

    private static byte[] FormatBatchLines(SettlementBatch batch)
    {
        var builder = new StringBuilder();
        builder.AppendLine($"HDR|{batch.BatchNumber}|{batch.ValueDate:yyyyMMdd}");
        foreach (TransferInstruction item in batch.Transfers)
        {
            builder.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"TXN|{item.ReferenceId}|{item.SourceIban}|{item.DestinationIban}|{item.Amount:F2}|{item.Currency}"));
        }

        return Encoding.UTF8.GetBytes(builder.ToString());
    }
}
