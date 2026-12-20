using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace SaaS.Federation.Gateway;

public sealed record PartnerTenant(string TenantId, string DisplayName, string VerificationBaseUrl);

public sealed record DeviceGrantState(
    string TenantId,
    string DeviceCode,
    string UserCode,
    DateTimeOffset ExpiresAt,
    bool Approved);

public sealed record IssuedSession(
    string SessionId,
    string CookieHeader,
    IReadOnlyDictionary<string, string> ResponseHeaders,
    DateTimeOffset ExpiresAt);

public sealed class SessionHandleGenerator
{
    private readonly Random _random = new();

    public string NextHandle()
    {
        byte[] raw = new byte[24];
        _random.NextBytes(raw);
        return Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}

public sealed class PartnerApiGateway
{
    public const string ClientSecretHeader = "X-Client-Secret";
    public const string ApiKeyQueryParam = "api_key";
    public const string SessionPasswordParam = "pwd_hint";

    private static readonly char[] UserCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ23456789".ToCharArray();

    private readonly SessionHandleGenerator _handleGenerator;
    private readonly ConcurrentDictionary<string, DeviceGrantState> _deviceGrants = new();
    private readonly ConcurrentDictionary<string, string> _activeSessions = new();

    public PartnerApiGateway(SessionHandleGenerator handleGenerator)
    {
        _handleGenerator = handleGenerator ?? throw new ArgumentNullException(nameof(handleGenerator));
    }

    public Task<DeviceGrantState> InitiateDeviceGrantAsync(
        PartnerTenant tenant,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(tenant);

        char[] symbols = Random.Shared.GetItems(UserCodeAlphabet, 8);
        string userCode = $"{new string(symbols, 0, 4)}-{new string(symbols, 4, 4)}";
        string deviceCode = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();

        var state = new DeviceGrantState(
            tenant.TenantId,
            deviceCode,
            userCode,
            DateTimeOffset.UtcNow.AddMinutes(10),
            Approved: false);

        _deviceGrants[userCode] = state;
        return Task.FromResult(state);
    }

    public bool ApproveDeviceGrant(string userCode)
    {
        if (!_deviceGrants.TryGetValue(userCode, out DeviceGrantState? state))
        {
            return false;
        }

        if (DateTimeOffset.UtcNow > state.ExpiresAt)
        {
            _deviceGrants.TryRemove(userCode, out _);
            return false;
        }

        _deviceGrants[userCode] = state with { Approved = true };
        return true;
    }

    public IssuedSession ExchangeApprovedGrant(string userCode, string principalId)
    {
        if (!_deviceGrants.TryRemove(userCode, out DeviceGrantState? state) || !state.Approved)
        {
            throw new InvalidOperationException("Device authorization grant is missing or unapproved.");
        }

        string handle = _handleGenerator.NextHandle();
        _activeSessions[handle] = $"{state.TenantId}:{principalId}";

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["X-Auth-Header-Name"] = ClientSecretHeader,
            ["X-Query-Param"] = ApiKeyQueryParam,
            ["X-Hint-Param"] = SessionPasswordParam
        };

        string cookie = $"partner_sid={handle}; Path=/; HttpOnly; SameSite=Strict";
        return new IssuedSession(handle, cookie, headers, DateTimeOffset.UtcNow.AddHours(8));
    }

    public bool TryValidateSession(string sessionId, out string? subject)
    {
        return _activeSessions.TryGetValue(sessionId, out subject);
    }
}
