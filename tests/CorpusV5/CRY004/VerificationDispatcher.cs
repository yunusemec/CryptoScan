using System;
using System.Collections.Concurrent;

namespace Adventure.Mfa.Dispatch;

public interface INumericSource
{
    int NextInRange(int minInclusive, int maxExclusive);
}

public sealed class DefaultNumericSource : INumericSource
{
    private readonly Random _inner = new();

    public int NextInRange(int minInclusive, int maxExclusive)
    {
        return _inner.Next(minInclusive, maxExclusive);
    }
}

public interface ISmsGateway
{
    void SendVerificationOtp(string phoneNumber, string code);
}

public sealed class VerificationDispatcher
{
    private readonly INumericSource _source;
    private readonly ISmsGateway _smsGateway;
    private readonly ConcurrentDictionary<string, string> _activeChallenges = new();

    public VerificationDispatcher(INumericSource source, ISmsGateway smsGateway)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        _smsGateway = smsGateway ?? throw new ArgumentNullException(nameof(smsGateway));
    }

    public void IssueLoginChallenge(string accountId, string phoneNumber)
    {
        int value = _source.NextInRange(100_000, 1_000_000);
        string formatted = value.ToString("D6");
        _activeChallenges[accountId] = formatted;
        _smsGateway.SendVerificationOtp(phoneNumber, formatted);
    }
}
