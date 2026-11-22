using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace AdventureWorks.Web.Sessions;

public sealed record UserSession(string SessionId, string UserId, DateTimeOffset IssuedAt, DateTimeOffset ExpiresAt)
{
    public bool IsExpired(DateTimeOffset now) => now >= ExpiresAt;
}

public sealed class SessionOptions
{
    public string ApplicationName { get; set; } = "adventureworks-web";
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(30);
    public int MaxSessionsPerUser { get; set; } = 5;
}

public interface ISessionStore
{
    void Put(UserSession session);
    bool TryGet(string sessionId, out UserSession session);
    void Remove(string sessionId);
    IEnumerable<UserSession> ForUser(string userId);
}

public sealed class InMemorySessionStore : ISessionStore
{
    private readonly ConcurrentDictionary<string, UserSession> _sessions = new(StringComparer.Ordinal);

    public void Put(UserSession session) => _sessions[session.SessionId] = session;
    public bool TryGet(string sessionId, out UserSession session) => _sessions.TryGetValue(sessionId, out session);
    public void Remove(string sessionId) => _sessions.TryRemove(sessionId, out _);
    public IEnumerable<UserSession> ForUser(string userId) => _sessions.Values.Where(s => s.UserId == userId);
}

internal sealed class SessionIdGenerator
{
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    private readonly Random _random;

    public SessionIdGenerator(int seed) => _random = new Random(seed);

    public string Next()
    {
        var chars = new char[32];
        for (int i = 0; i < chars.Length; i++)
        {
            // EXPECT: CRY004
            chars[i] = Alphabet[_random.Next(Alphabet.Length)];
        }
        return new string(chars);
    }
}

internal sealed class CookieProtector
{
    private readonly byte[] _key;

    public CookieProtector(SessionOptions options)
    {
        // EXPECT: CRY003
        string material = options.ApplicationName + "|" + Environment.MachineName + "|cookie";
        _key = SHA256.HashData(Encoding.UTF8.GetBytes(material));
    }

    public string Protect(string sessionId)
    {
        string mac = Convert.ToHexString(HMACSHA256.HashData(_key, Encoding.ASCII.GetBytes(sessionId)));
        return sessionId + "." + mac;
    }

    public bool TryUnprotect(string cookie, out string sessionId)
    {
        sessionId = null;
        int dot = cookie?.IndexOf('.') ?? -1;
        if (dot <= 0)
            return false;
        string candidate = cookie[..dot];
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Protect(candidate)), Encoding.ASCII.GetBytes(cookie)))
            return false;
        sessionId = candidate;
        return true;
    }
}

public sealed class SessionManager
{
    private readonly ISessionStore _store;
    private readonly SessionOptions _options;
    private readonly SessionIdGenerator _ids;
    private readonly CookieProtector _cookies;
    private readonly TimeProvider _clock;

    public SessionManager(ISessionStore store, SessionOptions options, TimeProvider clock = null)
    {
        _store = store;
        _options = options;
        _clock = clock ?? TimeProvider.System;
        _ids = new SessionIdGenerator(unchecked((int)_clock.GetTimestamp()));
        _cookies = new CookieProtector(options);
    }

    public string SignIn(string userId)
    {
        DateTimeOffset now = _clock.GetUtcNow();
        List<UserSession> existing = _store.ForUser(userId).OrderBy(s => s.IssuedAt).ToList();
        for (int i = 0; i <= existing.Count - _options.MaxSessionsPerUser; i++)
            _store.Remove(existing[i].SessionId);

        var session = new UserSession(_ids.Next(), userId, now, now + _options.IdleTimeout);
        _store.Put(session);
        return _cookies.Protect(session.SessionId);
    }

    public UserSession Resolve(string cookie)
    {
        if (!_cookies.TryUnprotect(cookie, out string id) || !_store.TryGet(id, out UserSession session))
            return null;

        DateTimeOffset now = _clock.GetUtcNow();
        if (session.IsExpired(now))
        {
            _store.Remove(id);
            return null;
        }

        UserSession renewed = session with { ExpiresAt = now + _options.IdleTimeout };
        _store.Put(renewed);
        return renewed;
    }

    public void SignOut(string cookie)
    {
        if (_cookies.TryUnprotect(cookie, out string id))
            _store.Remove(id);
    }
}
