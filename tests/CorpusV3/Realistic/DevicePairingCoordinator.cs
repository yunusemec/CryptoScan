using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace CorpusV3.Realistic.DevicePairing
{
    public enum FirmwareGeneration
    {
        V1,
        V2,
        V3,
    }

    public sealed record DeviceHello(string SerialNumber, FirmwareGeneration Firmware, byte[] PublicKey);

    public sealed record PairingResult(string SerialNumber, string Pin, byte[] SessionKey);

    public interface IDeviceLink
    {
        Task<DeviceHello> ReceiveHelloAsync(CancellationToken ct);
        Task SendAsync(byte[] frame, CancellationToken ct);
    }

    public interface IPinDisplay
    {
        void Show(string pin);
    }

    internal static class PinGenerator
    {
        private static readonly Random Source = new();

        // EXPECT: CRY004
        public static string NextPin() => Source.Next(0, 10_000).ToString("D4");
    }

    internal sealed class LegacyFrameCipher
    {
        // V1 firmware only implements raw block encryption without chaining.
        // EXPECT: CRY002
        private const CipherMode V1Mode = CipherMode.ECB;

        public static byte[] Wrap(byte[] sessionKey, byte[] frame)
        {
            using var aes = Aes.Create();
            aes.Key = sessionKey;
            aes.Mode = V1Mode;
            aes.Padding = PaddingMode.Zeros;
            using var enc = aes.CreateEncryptor();
            return enc.TransformFinalBlock(frame, 0, frame.Length);
        }
    }

    public sealed class PairingCoordinator
    {
        private readonly IDeviceLink _link;
        private readonly IPinDisplay _display;
        private readonly List<PairingResult> _paired = new();

        public event EventHandler<PairingResult>? DevicePaired;

        public PairingCoordinator(IDeviceLink link, IPinDisplay display)
        {
            _link = link;
            _display = display;
        }

        public IReadOnlyList<PairingResult> Paired => _paired;

        public async Task<PairingResult> PairAsync(CancellationToken ct = default)
        {
            DeviceHello hello = await _link.ReceiveHelloAsync(ct).ConfigureAwait(false);

            // EXPECT: CRY005
            using ECDiffieHellman local = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
            // EXPECT: CRY005
            using ECDiffieHellman remote = ECDiffieHellman.Create();
            remote.ImportSubjectPublicKeyInfo(hello.PublicKey, out _);

            string pin = PinGenerator.NextPin();
            _display.Show(pin);

            byte[] pinBytes = System.Text.Encoding.ASCII.GetBytes(pin);
            byte[] sessionKey = local.DeriveKeyFromHmac(remote.PublicKey, HashAlgorithmName.SHA256, pinBytes);

            byte[] ack = BuildAck(hello.SerialNumber);
            byte[] frame = hello.Firmware switch
            {
                FirmwareGeneration.V1 => LegacyFrameCipher.Wrap(sessionKey, ack),
                _ => SealModern(sessionKey, ack),
            };

            await _link.SendAsync(local.ExportSubjectPublicKeyInfo(), ct).ConfigureAwait(false);
            await _link.SendAsync(frame, ct).ConfigureAwait(false);

            var result = new PairingResult(hello.SerialNumber, pin, sessionKey);
            _paired.Add(result);
            DevicePaired?.Invoke(this, result);
            return result;
        }

        private static byte[] BuildAck(string serial) => System.Text.Encoding.UTF8.GetBytes($"ACK:{serial}");

        private static byte[] SealModern(byte[] key, byte[] plaintext)
        {
            using var gcm = new AesGcm(key, 16);
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] cipher = new byte[plaintext.Length];
            byte[] tag = new byte[16];
            gcm.Encrypt(nonce, plaintext, cipher, tag);
            return [.. nonce, .. tag, .. cipher];
        }
    }
}
