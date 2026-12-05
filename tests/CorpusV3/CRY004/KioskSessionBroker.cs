using System;
using System.Collections.Concurrent;
using System.Threading.Tasks;

namespace CorpusV3.Cry004.KioskSessionBrokerNs
{
    public sealed record KioskSession(string Id, string KioskName, DateTimeOffset Opened);

    public sealed class KioskSessionBroker
    {
        private readonly ConcurrentDictionary<string, KioskSession> _sessions = new();

        public event Action<KioskSession>? Opened;

        public async Task<KioskSession> OpenAsync(string kioskName, Func<Task<bool>> backendReady)
        {
            for (int attempt = 0; !await backendReady(); attempt++)
            {
                int jitterMs = Random.Shared.Next(50, 250);
                await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(5000, (1 << attempt) * 100 + jitterMs)));
            }

            var session = new KioskSession(NewSessionId(), kioskName, DateTimeOffset.UtcNow);
            _sessions[session.Id] = session;
            Opened?.Invoke(session);
            return session;
        }

        public bool IsValid(string sessionId) => _sessions.ContainsKey(sessionId);

        private static string NewSessionId() =>
            // EXPECT: CRY004
            Random.Shared.NextInt64().ToString("x16");
    }
}
