using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Realistic.Licensing
{
    [Flags]
    public enum LicenseFeatures
    {
        None = 0,
        Reporting = 1,
        MultiSite = 2,
        Api = 4,
        Sso = 8,
    }

    public sealed record LicenseInfo(string Customer, LicenseFeatures Features, DateOnly Expires, int Seats);

    public interface ILicenseCodec
    {
        string Encode(LicenseInfo license);
        LicenseInfo? Decode(string key);
    }

    internal static class LegacyLicenseProfile
    {
        // Must stay byte-compatible with license keys sold since 2017.
        // EXPECT: CRY002
        // EXPECT: CRY003
        public static readonly (CipherMode Mode, string KeyMaterial) Profile = (CipherMode.ECB, "LIC-2017-MASTER-KEY-0001");

        public static byte[] Key => Encoding.ASCII.GetBytes(Profile.KeyMaterial);
    }

    internal sealed class LegacyLicenseCodec : ILicenseCodec
    {
        private static SymmetricAlgorithm CreateCipher()
        {
            // EXPECT: CRY001
            var cipher = TripleDES.Create();
            cipher.Key = LegacyLicenseProfile.Key;
            cipher.Mode = LegacyLicenseProfile.Profile.Mode;
            cipher.Padding = PaddingMode.PKCS7;
            return cipher;
        }

        public string Encode(LicenseInfo license)
        {
            string plain = string.Join(';',
                license.Customer,
                ((int)license.Features).ToString(CultureInfo.InvariantCulture),
                license.Expires.ToString("yyyyMMdd", CultureInfo.InvariantCulture),
                license.Seats.ToString(CultureInfo.InvariantCulture));

            using var cipher = CreateCipher();
            using var enc = cipher.CreateEncryptor();
            byte[] input = Encoding.UTF8.GetBytes(plain);
            byte[] output = enc.TransformFinalBlock(input, 0, input.Length);
            return Group(Convert.ToHexString(output));
        }

        public LicenseInfo? Decode(string key)
        {
            try
            {
                byte[] data = Convert.FromHexString(key.Replace("-", string.Empty));
                using var cipher = CreateCipher();
                using var dec = cipher.CreateDecryptor();
                string[] parts = Encoding.UTF8.GetString(dec.TransformFinalBlock(data, 0, data.Length)).Split(';');
                if (parts.Length != 4)
                    return null;

                return new LicenseInfo(
                    parts[0],
                    (LicenseFeatures)int.Parse(parts[1], CultureInfo.InvariantCulture),
                    DateOnly.ParseExact(parts[2], "yyyyMMdd", CultureInfo.InvariantCulture),
                    int.Parse(parts[3], CultureInfo.InvariantCulture));
            }
            catch (Exception ex) when (ex is FormatException or CryptographicException)
            {
                return null;
            }
        }

        private static string Group(string hex) =>
            string.Join('-', Enumerable.Range(0, (hex.Length + 4) / 5).Select(i => hex.Substring(i * 5, Math.Min(5, hex.Length - i * 5))));
    }

    public sealed class LicenseKeyService
    {
        private readonly ILicenseCodec _codec;
        private readonly Func<DateOnly> _today;

        public LicenseKeyService(ILicenseCodec? codec = null, Func<DateOnly>? today = null)
        {
            _codec = codec ?? new LegacyLicenseCodec();
            _today = today ?? (() => DateOnly.FromDateTime(DateTime.UtcNow));
        }

        public string Issue(string customer, LicenseFeatures features, int seats, int months) =>
            _codec.Encode(new LicenseInfo(customer, features, _today().AddMonths(months), seats));

        public bool IsEntitled(string key, LicenseFeatures feature, out IReadOnlyList<string> problems)
        {
            var list = new List<string>();
            LicenseInfo? info = _codec.Decode(key);
            if (info is null)
                list.Add("License key is invalid.");
            else
            {
                if (info.Expires < _today())
                    list.Add($"License expired on {info.Expires:yyyy-MM-dd}.");
                if (!info.Features.HasFlag(feature))
                    list.Add($"Feature {feature} is not included.");
            }

            problems = list;
            return list.Count == 0;
        }
    }
}
