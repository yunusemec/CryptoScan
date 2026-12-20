using System;
using System.Security.Cryptography;

namespace Fabrikam.Export.Configuration;

public interface ICipherSettings
{
    CipherMode PreferredMode { get; }
    PaddingMode PreferredPadding { get; }
}

public sealed class ExportCipherSettings : ICipherSettings
{
    public const string CipherKeySetting = "Export:KeyId";

    public CipherMode PreferredMode => CipherMode.ECB;
    public PaddingMode PreferredPadding => PaddingMode.PKCS7;
}

public sealed class ExportCipherPipeline
{
    private readonly ICipherSettings _settings;

    public ExportCipherPipeline(ICipherSettings settings)
    {
        _settings = settings ?? throw new ArgumentNullException(nameof(settings));
    }

    public byte[] TransformPayload(byte[] key, byte[] payload)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = _settings.PreferredMode;
        aes.Padding = _settings.PreferredPadding;

        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return encryptor.TransformFinalBlock(payload, 0, payload.Length);
    }
}
