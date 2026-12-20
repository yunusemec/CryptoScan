using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

namespace Adventure.OAuth.DeviceFlow;

public sealed record DeviceAuthorizationResponse(
    string DeviceCode,
    string UserCode,
    string VerificationUri,
    int ExpiresInSeconds);

public sealed class DevicePairingService
{
    private static readonly char[] Symbols = "BCDFGHJKLMNPQRSTVWXZ23456789".ToCharArray();
    private readonly ConcurrentDictionary<string, string> _pendingAuthorizations = new();

    public Task<DeviceAuthorizationResponse> StartPairingAsync(
        string clientId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        char[] picked = Random.Shared.GetItems(Symbols, 8);
        string formatted = $"{new string(picked, 0, 4)}-{new string(picked, 4, 4)}";
        string deviceHandle = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));

        _pendingAuthorizations[formatted] = $"{clientId}:{deviceHandle}";

        var response = new DeviceAuthorizationResponse(
            DeviceCode: deviceHandle,
            UserCode: formatted,
            VerificationUri: "https://auth.example.test/device",
            ExpiresInSeconds: 600);

        return Task.FromResult(response);
    }
}
