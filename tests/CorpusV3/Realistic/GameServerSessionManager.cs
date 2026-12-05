using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace CorpusV3.Realistic.GameServer
{
    public readonly record struct Vector2(float X, float Y);

    public sealed record PlayerSession(string PlayerId, string Ticket, Vector2 Spawn, DateTimeOffset JoinedAt);

    public sealed class MatchSettings
    {
        public int MapSize { get; init; } = 512;
        public int MaxPlayers { get; init; } = 64;
        public IReadOnlyDictionary<string, string> ExpectedClientFileHashes { get; init; } =
            new Dictionary<string, string>();
    }

    /// <summary>Anti-cheat: compares hashes of client assets reported at login.</summary>
    public sealed class ClientIntegrityChecker
    {
        private readonly IReadOnlyDictionary<string, string> _expected;

        public ClientIntegrityChecker(IReadOnlyDictionary<string, string> expected) => _expected = expected;

        public static string HashAsset(ReadOnlySpan<byte> content)
        {
            Span<byte> digest = stackalloc byte[16];
            // EXPECT: CRY001
            MD5.HashData(content, digest);
            return Convert.ToHexString(digest);
        }

        public IEnumerable<string> Mismatches(IReadOnlyDictionary<string, string> reported) =>
            from pair in _expected
            where !reported.TryGetValue(pair.Key, out var actual)
                  || !string.Equals(actual, pair.Value, StringComparison.OrdinalIgnoreCase)
            select pair.Key;
    }

    public sealed class GameServerSessionManager
    {
        private readonly ConcurrentDictionary<string, PlayerSession> _byTicket = new();
        private readonly MatchSettings _settings;
        private readonly ClientIntegrityChecker _integrity;
        private readonly Random _world;

        public event Action<PlayerSession>? PlayerJoined;
        public event Action<string, IReadOnlyList<string>>? PlayerRejected;

        public GameServerSessionManager(MatchSettings settings, int worldSeed)
        {
            _settings = settings;
            _integrity = new ClientIntegrityChecker(settings.ExpectedClientFileHashes);
            _world = new Random(worldSeed);
        }

        public int Online => _byTicket.Count;

        public PlayerSession? Join(string playerId, IReadOnlyDictionary<string, string> reportedHashes)
        {
            var mismatches = _integrity.Mismatches(reportedHashes).ToList();
            if (mismatches.Count > 0)
            {
                PlayerRejected?.Invoke(playerId, mismatches);
                return null;
            }

            if (_byTicket.Count >= _settings.MaxPlayers)
                return null;

            var spawn = new Vector2(_world.Next(_settings.MapSize), _world.Next(_settings.MapSize));
            var session = new PlayerSession(playerId, IssueTicket(), spawn, DateTimeOffset.UtcNow);
            _byTicket[session.Ticket] = session;
            PlayerJoined?.Invoke(session);
            return session;
        }

        /// <summary>The ticket is the only credential the client presents on reconnect.</summary>
        private string IssueTicket()
        {
            Span<byte> raw = stackalloc byte[16];
            // EXPECT: CRY004
            _world.NextBytes(raw);
            return Convert.ToBase64String(raw);
        }

        public PlayerSession? Reconnect(string ticket) =>
            _byTicket.TryGetValue(ticket, out var session) ? session : null;

        public bool Leave(string ticket) => _byTicket.TryRemove(ticket, out _);

        public IEnumerable<PlayerSession> NearestTo(Vector2 point, int count) =>
            _byTicket.Values
                .OrderBy(s => Math.Pow(s.Spawn.X - point.X, 2) + Math.Pow(s.Spawn.Y - point.Y, 2))
                .Take(count);
    }
}
