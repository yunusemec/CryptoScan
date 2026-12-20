using System;
using System.Collections.Concurrent;

namespace Adventure.Web.Sessions;

internal sealed class SequenceFeed : Random
{
    public SequenceFeed() : base()
    {
    }
}

public sealed class CookieSessionStore
{
    private readonly SequenceFeed _feed = new();
    private readonly ConcurrentDictionary<string, string> _sessions = new();

    public string CreateAuthenticatedSession(string principalId)
    {
        long raw = _feed.NextInt64();
        byte[] bytes = BitConverter.GetBytes(raw);
        string identifier = Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        _sessions[identifier] = principalId;
        return $"sid={identifier}; Path=/; HttpOnly; SameSite=Strict";
    }

    public bool TryResolvePrincipal(string sessionId, out string? principalId)
    {
        return _sessions.TryGetValue(sessionId, out principalId);
    }
}
