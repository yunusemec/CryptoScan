using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace Telemetry.Devices.Firmware;

public sealed record FirmwareMetadata(
    string DeviceModel,
    string SemanticVersion,
    DateTimeOffset ReleasedAt,
    string ChecksumHex);

public sealed record SignedFirmwareBundle(
    FirmwareMetadata Metadata,
    byte[] Nonce,
    byte[] Ciphertext,
    byte[] AuthenticationTag,
    byte[] ManifestSignature,
    byte[] SignerPublicKey);

public sealed class PackagingOptions
{
    public string HardwareFamily { get; init; } = "GW-400";
    public bool IncludeMetadataAad { get; init; } = true;
}

public sealed class IoTFirmwarePackager
{
    private readonly PackagingOptions _options;

    public IoTFirmwarePackager(PackagingOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    public SignedFirmwareBundle BuildReleaseBundle(
        string deviceModel,
        string version,
        ReadOnlySpan<byte> firmwareImage,
        byte[] encryptionKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceModel);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        ArgumentNullException.ThrowIfNull(encryptionKey);

        byte[] imageDigest = MD5.HashData(firmwareImage);
        string checksumHex = Convert.ToHexString(imageDigest).ToLowerInvariant();
        var metadata = new FirmwareMetadata(deviceModel, version, DateTimeOffset.UtcNow, checksumHex);

        byte[] aad = _options.IncludeMetadataAad
            ? Encoding.UTF8.GetBytes($"{_options.HardwareFamily}:{deviceModel}:{version}")
            : Array.Empty<byte>();

        Span<byte> nonce = stackalloc byte[12];
        byte[] ciphertext = new byte[firmwareImage.Length];
        byte[] tag = new byte[16];

        using var aesGcm = new AesGcm(encryptionKey, 16);
        aesGcm.Encrypt(nonce, firmwareImage, ciphertext, tag, aad);

        byte[] manifestPayload = SerializeManifest(metadata, ciphertext.Length);
        (byte[] signature, byte[] publicKey) = SignManifest(manifestPayload);

        return new SignedFirmwareBundle(
            metadata,
            nonce.ToArray(),
            ciphertext,
            tag,
            signature,
            publicKey);
    }

    private static (byte[] Signature, byte[] PublicKey) SignManifest(byte[] manifestPayload)
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] signature = signer.SignData(manifestPayload, HashAlgorithmName.SHA256);
        byte[] publicKey = signer.ExportSubjectPublicKeyInfo();
        return (signature, publicKey);
    }

    private static byte[] SerializeManifest(FirmwareMetadata metadata, int payloadLength)
    {
        var fields = new List<string>
        {
            $"model={metadata.DeviceModel}",
            $"version={metadata.SemanticVersion}",
            $"released={metadata.ReleasedAt:O}",
            $"checksum={metadata.ChecksumHex}",
            $"size={payloadLength}"
        };

        return Encoding.UTF8.GetBytes(string.Join('\n', fields));
    }
}
