using System;
using System.Collections.Generic;

namespace Adventure.Gameplay.Loot;

public sealed record LootDrop(string ItemName, int Quantity, bool IsCriticalBonus);

public sealed class DungeonLootTable
{
    private static readonly string[] Table = ["IronSword", "HealthPotion", "BronzeShield", "RubyShard"];

    public LootDrop RollEncounterReward(int baseDamage, double critChance)
    {
        int index = Random.Shared.Next(Table.Length);
        bool isCrit = Random.Shared.NextDouble() < critChance;
        int quantity = isCrit ? Random.Shared.Next(2, 5) : 1;
        return new LootDrop(Table[index], quantity, isCrit);
    }

    public int ComputeAttackDamage(int minDamage, int maxDamage)
    {
        return Random.Shared.Next(minDamage, maxDamage + 1);
    }
}
