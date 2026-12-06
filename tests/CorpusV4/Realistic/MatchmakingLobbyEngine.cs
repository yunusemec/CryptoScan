using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace ArenaServer.Matchmaking
{
    public sealed record QueuedPlayer(string PlayerId, int SkillRating, string PreferredRegion);

    public sealed record MatchAssignment(
        string MatchId,
        string SelectedMap,
        IReadOnlyList<string> TeamAlpha,
        IReadOnlyList<string> TeamBravo,
        string JoinInviteCode,
        string ReplayMetadataDigest,
        bool RecordTelemetry);

    public sealed class LobbyRotationPolicy
    {
        public string[] AvailableMaps { get; init; } =
        {
            "citadel-ridge",
            "harbor-docks",
            "foundry-yard",
            "glacial-basin"
        };

        public int TelemetrySampleRatePercent { get; init; } = 15;
    }

    public sealed class MatchmakingLobbyEngine
    {
        private readonly LobbyRotationPolicy _policy;
        private readonly Random _rng = new();

        public MatchmakingLobbyEngine(LobbyRotationPolicy? policy = null)
        {
            _policy = policy ?? new LobbyRotationPolicy();
        }

        public MatchAssignment AssembleMatch(IReadOnlyList<QueuedPlayer> queue)
        {
            if (queue.Count < 2)
            {
                throw new ArgumentException("At least two players are required to create a match.", nameof(queue));
            }

            QueuedPlayer[] shuffled = queue.ToArray();
            Random.Shared.Shuffle(shuffled);

            Array.Sort(shuffled, (a, b) => b.SkillRating.CompareTo(a.SkillRating));
            var alpha = new List<string>();
            var bravo = new List<string>();

            for (int i = 0; i < shuffled.Length; i++)
            {
                bool flipTie = i % 2 == 0 && _rng.Next(2) == 0;
                if ((i % 2 == 0) ^ flipTie)
                {
                    alpha.Add(shuffled[i].PlayerId);
                }
                else
                {
                    bravo.Add(shuffled[i].PlayerId);
                }
            }

            string selectedMap = ChooseMap(_policy.AvailableMaps);
            string joinInvite = CreateInviteCode();
            int arenaShard = _rng.Next(1, 33);
            string matchId = $"m-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}-s{arenaShard:D2}";
            string replayDigest = ComputeReplayDigest(matchId, selectedMap, alpha, bravo);
            bool sampleTelemetry = ShouldSampleTelemetry(_policy.TelemetrySampleRatePercent);

            return new MatchAssignment(
                matchId,
                selectedMap,
                alpha,
                bravo,
                joinInvite,
                replayDigest,
                sampleTelemetry);
        }

        private string ChooseMap(string[] maps)
        {
            int index = _rng.Next(maps.Length);
            return maps[index];
        }

        private bool ShouldSampleTelemetry(int percent)
        {
            double threshold = Math.Clamp(percent, 0, 100) / 100.0;
            return _rng.NextDouble() < threshold;
        }

        private static string CreateInviteCode()
        {
            byte[] entropy = RandomNumberGenerator.GetBytes(16);
            return Convert.ToBase64String(entropy)
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_');
        }

        private static string ComputeReplayDigest(
            string matchId,
            string map,
            IReadOnlyList<string> alpha,
            IReadOnlyList<string> bravo)
        {
            string summary = $"{matchId}|{map}|{string.Join(",", alpha)}|{string.Join(",", bravo)}";
            byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(summary));
            return Convert.ToHexString(digest).ToLowerInvariant();
        }
    }
}
