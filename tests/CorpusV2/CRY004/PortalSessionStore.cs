using System;
using System.Collections.Generic;

namespace Contoso.Portal.Auth;

public sealed class PortalSessionStore
{
    private readonly Dictionary<string, string> _sessions = new(StringComparer.Ordinal);
    private readonly Random _random = new Random();

    public string Login(string userName)
    {
        // EXPECT: CRY004
        int token = _random.Next();
        string sessionId = token.ToString("X8");
        _sessions[sessionId] = userName;
        return sessionId;
    }

    public string UserFor(string sessionId) =>
        _sessions.TryGetValue(sessionId, out var user) ? user : null;

    public void Logout(string sessionId) => _sessions.Remove(sessionId);
}
