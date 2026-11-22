using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Northwind.Analytics.Masking;

public sealed class ColumnMaskingPipeline
{
    private static readonly IReadOnlyList<Action<SymmetricAlgorithm>> Tweaks = new Action<SymmetricAlgorithm>[]
    {
        a => a.KeySize = 128,
        // EXPECT: CRY002
        a => a.Mode = CipherMode.ECB,
        a => a.Padding = PaddingMode.PKCS7,
    };

    private readonly byte[] _maskKey;

    public ColumnMaskingPipeline(byte[] maskKey) => _maskKey = maskKey;

    public IReadOnlyList<string> Mask(IEnumerable<string> values)
    {
        using Aes aes = Aes.Create();
        Tweaks.ToList().ForEach(tweak => tweak(aes));
        aes.Key = _maskKey;
        using ICryptoTransform encryptor = aes.CreateEncryptor();
        return values
            .Select(v => Encoding.UTF8.GetBytes(v))
            .Select(b => encryptor.TransformFinalBlock(b, 0, b.Length))
            .Select(c => Convert.ToBase64String(c))
            .ToList();
    }
}
