using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry002.TelemetryPacketCodecNs
{
    public sealed class TelemetryPacketCodec
    {
        private readonly byte[] _key;
        private readonly string _profile;

        public TelemetryPacketCodec(byte[] key, string profile)
        {
            _key = key;
            _profile = profile;
        }

        private static CipherMode ModeFor(string profile) => profile.ToLowerInvariant() switch
        {
            "secure" => CipherMode.CBC,
            "stream" => CipherMode.CFB,
            // low-power sensors cannot afford IV bytes on the radio link
            // EXPECT: CRY002
            "lowpower" => CipherMode.ECB,
            _ => CipherMode.CBC,
        };

        public byte[] Encode(byte[] payload, byte[] iv)
        {
            using var aes = Aes.Create();
            aes.Key = _key;
            aes.Mode = ModeFor(_profile);
            aes.IV = iv;
            using var enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(payload, 0, payload.Length);
        }
    }
}
