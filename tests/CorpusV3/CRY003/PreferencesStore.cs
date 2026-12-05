using System;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry003.PreferencesStoreNs
{
    internal static class Branding
    {
        public const string ProductName = "Northwind Desktop";
        // EXPECT: CRY003
        public const string InstallSecret = "nw-desktop-7f3a91c2";
    }

    internal static class KeyDerivationExtensions
    {
        public static byte[] ToAesKey(this string material) =>
            SHA256.HashData(Encoding.UTF8.GetBytes(material));
    }

    public sealed class PreferencesStore
    {
        private static readonly Lazy<byte[]> Key = new(() => Branding.InstallSecret.ToAesKey());

        public string Title => $"{Branding.ProductName} preferences";

        public byte[] Save(string preferencesJson)
        {
            using var aes = Aes.Create();
            aes.Key = Key.Value;
            aes.GenerateIV();
            byte[] body = aes.EncryptCbc(Encoding.UTF8.GetBytes(preferencesJson), aes.IV);
            return [.. aes.IV, .. body];
        }
    }
}
