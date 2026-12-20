using System;
using System.Security.Cryptography;
using System.Text;

namespace Contoso.Vault.Assembly;

public sealed partial class KeyMaterialAssembler
{
    private const string SegmentA = "k7mP2qR9";
    private const string SegmentB = "vL4xN8wB";
    private const string SegmentC = "zT6cH1jF9dQ3yS5u";

    public byte[] ProtectPayload(byte[] iv, byte[] plaintext)
    {
        byte[] key = BuildKeyMaterial();
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7);
    }
}

public sealed partial class KeyMaterialAssembler
{
    private static byte[] BuildKeyMaterial()
    {
        string assembled = string.Concat(SegmentA, SegmentB, SegmentC);
        return Encoding.UTF8.GetBytes(assembled);
    }
}
