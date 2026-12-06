using System;
using System.Collections.Generic;

namespace LoadBench.Fixtures
{
    public sealed record SyntheticOrder(string Sku, int Quantity, decimal UnitPrice, double WeightKg);

    public sealed class OrderFixtureGenerator
    {
        private static readonly string[] CatalogSkus = { "BK-101", "KB-204", "MN-309", "HD-412", "MS-518" };

        public SyntheticOrder[] GenerateBatch(int count, int seed)
        {
            var rng = new Random(seed);
            var rows = new SyntheticOrder[count];
            for (int i = 0; i < count; i++)
            {
                string sku = CatalogSkus[rng.Next(CatalogSkus.Length)];
                int qty = rng.Next(1, 12);
                decimal price = Math.Round((decimal)(rng.NextDouble() * 180.0 + 9.99), 2);
                double weight = Math.Round(rng.NextDouble() * 4.5 + 0.2, 2);
                rows[i] = new SyntheticOrder(sku, qty, price, weight);
            }

            rng.Shuffle(rows);
            return rows;
        }
    }
}
