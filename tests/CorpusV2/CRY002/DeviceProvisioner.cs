using System;
using System.Security.Cryptography;

namespace Proseware.Iot.Provisioning;

public enum FirmwareFamily { Gen1, Gen2, Gen3 }

public sealed class DeviceProvisioner
{
    private readonly Func<FirmwareFamily, byte[]> _keyLookup;

    public DeviceProvisioner(Func<FirmwareFamily, byte[]> keyLookup) => _keyLookup = keyLookup;

    private static CipherMode ModeFor(FirmwareFamily family) => family switch
    {
        // EXPECT: CRY002
        FirmwareFamily.Gen1 => CipherMode.ECB,
        FirmwareFamily.Gen2 => CipherMode.CBC,
        FirmwareFamily.Gen3 => CipherMode.CBC,
        _ => throw new ArgumentOutOfRangeException(nameof(family)),
    };

    public byte[] BuildProvisioningBlob(FirmwareFamily family, byte[] config)
    {
        using Aes aes = Aes.Create();
        aes.Key = _keyLookup(family);
        aes.Mode = ModeFor(family);
        aes.GenerateIV();
        using ICryptoTransform encryptor = aes.CreateEncryptor();
        byte[] body = encryptor.TransformFinalBlock(config, 0, config.Length);
        byte[] blob = new byte[1 + aes.IV.Length + body.Length];
        blob[0] = (byte)family;
        aes.IV.CopyTo(blob, 1);
        body.CopyTo(blob, 1 + aes.IV.Length);
        return blob;
    }
}
