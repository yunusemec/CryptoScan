using System;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Freight.Logistics.Manifests;

public sealed record ShipmentItem(string Sku, int Quantity, decimal WeightKg);

public sealed record ShipmentManifest(
    string ManifestId,
    string CarrierId,
    string OriginPort,
    string DestinationPort,
    DateOnly DispatchDate,
    IReadOnlyList<ShipmentItem> Items);

public sealed record SealedManifestEnvelope(
    string ManifestId,
    byte[] Nonce,
    byte[] Ciphertext,
    byte[] Tag,
    byte[] EphemeralPublicKey,
    byte[] PeerKeyFingerprint);

public sealed class ManifestSerializer
{
    public byte[] Serialize(ShipmentManifest manifest)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"{manifest.ManifestId}|{manifest.CarrierId}|{manifest.OriginPort}->{manifest.DestinationPort}|{manifest.DispatchDate:yyyy-MM-dd}");
        foreach (ShipmentItem item in manifest.Items)
        {
            sb.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"ITEM|{item.Sku}|{item.Quantity}|{item.WeightKg:F3}"));
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }
}

public sealed class SupplyChainManifestBroker
{
    private readonly ManifestSerializer _serializer;

    public SupplyChainManifestBroker(ManifestSerializer serializer)
    {
        _serializer = serializer ?? throw new ArgumentNullException(nameof(serializer));
    }

    public SealedManifestEnvelope SealForCarrier(
        ShipmentManifest manifest,
        ECDiffieHellmanPublicKey carrierPublicKey)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(carrierPublicKey);

        byte[] plaintext = _serializer.Serialize(manifest);
        byte[] derivedKey = SHA256.HashData(
            Encoding.UTF8.GetBytes($"{manifest.CarrierId}|{manifest.OriginPort}|{manifest.DispatchDate:yyyyMMdd}"));

        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        byte[] aad = Encoding.UTF8.GetBytes($"{manifest.ManifestId}:{manifest.DestinationPort}");

        using var aesGcm = new AesGcm(derivedKey, 16);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);

        (byte[] ephemeralPublic, byte[] sharedSecretDigest) = EstablishCarrierChannel(carrierPublicKey);

        return new SealedManifestEnvelope(
            manifest.ManifestId,
            nonce,
            ciphertext,
            tag,
            ephemeralPublic,
            sharedSecretDigest);
    }

    private static (byte[] PublicKey, byte[] ChannelDigest) EstablishCarrierChannel(
        ECDiffieHellmanPublicKey carrierPublicKey)
    {
        using var localParty = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] shared = localParty.DeriveKeyFromHash(carrierPublicKey, HashAlgorithmName.SHA256);
        byte[] channelDigest = SHA256.HashData(shared);
        byte[] publicKey = localParty.PublicKey.ExportSubjectPublicKeyInfo();
        return (publicKey, channelDigest);
    }

    public byte[] ComputeDispatchSummary(ShipmentManifest manifest)
    {
        int totalUnits = 0;
        decimal totalWeight = 0m;
        foreach (ShipmentItem item in manifest.Items)
        {
            totalUnits += item.Quantity;
            totalWeight += item.WeightKg * item.Quantity;
        }

        string line = string.Create(
            CultureInfo.InvariantCulture,
            $"{manifest.ManifestId}:{totalUnits}:{totalWeight:F3}");
        return SHA256.HashData(Encoding.UTF8.GetBytes(line));
    }
}
