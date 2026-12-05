using System;

namespace CorpusV3.Cry004.TeamInviteServiceNs
{
    public sealed class TeamInviteService
    {
        private static readonly string[] Syllables = { "ka", "lo", "mi", "ra", "zu", "ten", "bo", "shi" };
        private static readonly char[] CodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".ToCharArray();

        private readonly Random _rng;

        public TeamInviteService(Random rng) => _rng = rng;

        /// <summary>Cosmetic suggestion shown in the "pick a team name" box.</summary>
        public string SuggestTeamName()
        {
            string[] parts = _rng.GetItems(Syllables, 3);
            string name = string.Concat(parts);
            return char.ToUpperInvariant(name[0]) + name[1..];
        }

        /// <summary>Anyone holding this code can join the team without approval.</summary>
        public string CreateJoinCode()
        {
            // EXPECT: CRY004
            char[] code = _rng.GetItems(CodeAlphabet, 10);
            return new string(code);
        }
    }
}
