using System;
using System.Collections.Generic;

namespace TabletopSim.Encounters
{
    public sealed record EncounterOutcome(int AttackRoll, int LootTokenCount, string ChosenEnemy);

    public sealed class DungeonEncounterEngine
    {
        private readonly Random _rng = new();

        public EncounterOutcome RollEncounter(IReadOnlyList<string> enemyPool)
        {
            int attackRoll = _rng.Next(1, 21);
            int lootTokenCount = _rng.Next(5, 50);
            string chosen = SampleOne(enemyPool);
            return new EncounterOutcome(attackRoll, lootTokenCount, chosen);
        }

        private string SampleOne(IReadOnlyList<string> candidates)
        {
            string selected = candidates[0];
            for (int i = 1; i < candidates.Count; i++)
            {
                if (_rng.NextDouble() < 1.0 / (i + 1))
                {
                    selected = candidates[i];
                }
            }

            return selected;
        }
    }
}
