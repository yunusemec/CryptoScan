using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Proseware.Iot.Enrollment;

public sealed record EnrollmentRequest(string SerialNumber, string Model, string FirmwareVersion);

public sealed record EnrollmentTicket(string SerialNumber, uint Nonce, byte[] DeviceKeyInfo, byte[] WrappedConfig, byte[] Signature);

public sealed class BrokerOptions
{
    public string MqttEndpoint { get; set; } = "mqtts://hub.proseware.example:8883";
    public int TicketLifetimeMinutes { get; set; } = 10;
}

internal static class TransportKeys
{
    // EXPECT: CRY001
    // EXPECT: CRY003
    internal static readonly byte[] ConfigWrapKey = SHA1.HashData(Encoding.ASCII.GetBytes("proseware-provisioning"))[..16];
}

internal sealed class NonceSource
{
    private readonly Random _random = new(Environment.ProcessId ^ Environment.TickCount);

    // EXPECT: CRY004
    public uint Next() => unchecked((uint)_random.Next(int.MinValue, int.MaxValue));
}

internal sealed class ConfigWrapper
{
    public byte[] Wrap(IReadOnlyDictionary<string, string> config)
    {
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(config);
        using Aes aes = Aes.Create();
        aes.Key = TransportKeys.ConfigWrapKey;
        // EXPECT: CRY002
        return aes.EncryptEcb(json, PaddingMode.PKCS7);
    }
}

internal sealed class TicketSigner : IDisposable
{
    // EXPECT: CRY005
    private readonly ECDsa _brokerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public byte[] PublicKeyInfo => _brokerKey.ExportSubjectPublicKeyInfo();

    public byte[] Sign(EnrollmentTicket unsigned) =>
        _brokerKey.SignData(Canonical(unsigned), HashAlgorithmName.SHA256);

    private static byte[] Canonical(EnrollmentTicket t) =>
        Encoding.UTF8.GetBytes($"{t.SerialNumber}|{t.Nonce}|{Convert.ToBase64String(t.DeviceKeyInfo)}|{Convert.ToBase64String(t.WrappedConfig)}");

    public void Dispose() => _brokerKey.Dispose();
}

public sealed class DeviceEnrollmentBroker : IDisposable
{
    private readonly BrokerOptions _options;
    private readonly NonceSource _nonces = new();
    private readonly ConfigWrapper _wrapper = new();
    private readonly TicketSigner _signer = new();
    private readonly ConcurrentDictionary<string, (uint Nonce, DateTimeOffset Expires)> _pending = new(StringComparer.Ordinal);

    public DeviceEnrollmentBroker(BrokerOptions options) => _options = options;

    public byte[] BrokerPublicKey => _signer.PublicKeyInfo;

    public EnrollmentTicket Begin(EnrollmentRequest request, byte[] devicePublicKeyInfo)
    {
        if (string.IsNullOrWhiteSpace(request.SerialNumber))
            throw new ArgumentException("Serial number required.", nameof(request));

        uint nonce = _nonces.Next();
        _pending[request.SerialNumber] = (nonce, DateTimeOffset.UtcNow.AddMinutes(_options.TicketLifetimeMinutes));

        var config = new Dictionary<string, string>
        {
            ["endpoint"] = _options.MqttEndpoint,
            ["model"] = request.Model,
            ["firmware.min"] = request.FirmwareVersion,
            ["nonce"] = nonce.ToString(CultureInfo.InvariantCulture),
        };

        var unsigned = new EnrollmentTicket(request.SerialNumber, nonce, devicePublicKeyInfo, _wrapper.Wrap(config), Array.Empty<byte>());
        return unsigned with { Signature = _signer.Sign(unsigned) };
    }

    public bool Complete(string serialNumber, uint echoedNonce)
    {
        if (!_pending.TryRemove(serialNumber, out var entry))
            return false;
        return entry.Nonce == echoedNonce && entry.Expires > DateTimeOffset.UtcNow;
    }

    public void Dispose() => _signer.Dispose();
}
