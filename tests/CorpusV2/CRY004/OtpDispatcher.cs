using System;
using System.Collections.Concurrent;
using System.Threading;
using System.Threading.Tasks;

namespace Fabrikam.Auth.TwoFactor;

public interface ISmsGateway
{
    Task SendAsync(string phoneNumber, string text, CancellationToken ct);
}

public sealed record PendingChallenge(string Code, DateTimeOffset ExpiresAt);

public sealed class OtpDispatcher
{
    private readonly ISmsGateway _sms;
    private readonly TimeProvider _clock;
    private readonly ConcurrentDictionary<string, PendingChallenge> _pending = new();

    public OtpDispatcher(ISmsGateway sms, TimeProvider clock = null) =>
        (_sms, _clock) = (sms, clock ?? TimeProvider.System);

    private static string NextCode() =>
        // EXPECT: CRY004
        Random.Shared.Next(0, 1_000_000).ToString("D6");

    public async Task ChallengeAsync(string userId, string phoneNumber, CancellationToken ct = default)
    {
        var challenge = new PendingChallenge(NextCode(), _clock.GetUtcNow().AddMinutes(5));
        _pending[userId] = challenge;
        await _sms.SendAsync(phoneNumber, $"Your sign-in code is {challenge.Code}", ct).ConfigureAwait(false);
    }

    public bool Confirm(string userId, string code) =>
        _pending.TryRemove(userId, out var pending)
        && pending.ExpiresAt > _clock.GetUtcNow()
        && string.Equals(pending.Code, code, StringComparison.Ordinal);
}
