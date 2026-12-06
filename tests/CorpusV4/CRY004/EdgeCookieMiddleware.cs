using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Threading.Tasks;

namespace WebFront.Sessions
{
    public sealed record AuthenticatedPrincipal(string UserId, string Role, DateTimeOffset IssuedAt);

    public static class CookieFormattingExtensions
    {
        public static string IssueCookieIdentifier(this DateTimeOffset timestamp)
        {
            long raw = Random.Shared.NextInt64(1, long.MaxValue);
            byte[] bytes = BitConverter.GetBytes(raw);
            return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        }
    }

    public sealed class EdgeCookieMiddleware
    {
        private const string SessionCookieName = "__Host-sid";
        private readonly ConcurrentDictionary<string, AuthenticatedPrincipal> _sessions = new();

        public Task<string> SignInAsync(
            string userId,
            string role,
            IDictionary<string, string> responseHeaders)
        {
            string identifier = DateTimeOffset.UtcNow.IssueCookieIdentifier();
            _sessions[identifier] = new AuthenticatedPrincipal(userId, role, DateTimeOffset.UtcNow);
            responseHeaders["Set-Cookie"] = $"{SessionCookieName}={identifier}; Path=/; HttpOnly; Secure; SameSite=Lax";
            return Task.FromResult(identifier);
        }
    }
}
