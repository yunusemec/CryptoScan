using System;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Threading.Tasks;

namespace IdentityEdge.Devices
{
    public sealed class GlyphSelector
    {
        private readonly Random _inner = new();

        public char[] Pick(char[] pool, int length) => _inner.GetItems(pool, length);
    }

    public sealed record DeviceAuthorizationEntry(
        string DeviceReference,
        string UserCode,
        string ClientId,
        DateTimeOffset ExpiresAt);

    public sealed class PortalSignInFlow
    {
        private static readonly char[] Glyphs = "BCDFGHJKLMNPQRSTVWXZ".ToCharArray();
        private readonly GlyphSelector _selector = new();
        private readonly ConcurrentDictionary<string, DeviceAuthorizationEntry> _pending = new();

        public Task<DeviceAuthorizationEntry> PostDeviceAuthorizationAsync(string clientId)
        {
            string deviceRef = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
            char[] picked = _selector.Pick(Glyphs, 8);
            string formatted = $"{new string(picked, 0, 4)}-{new string(picked, 4, 4)}";

            var entry = new DeviceAuthorizationEntry(
                DeviceReference: deviceRef,
                UserCode: formatted,
                ClientId: clientId,
                ExpiresAt: DateTimeOffset.UtcNow.AddMinutes(10));

            _pending[deviceRef] = entry;
            return Task.FromResult(entry);
        }
    }
}
