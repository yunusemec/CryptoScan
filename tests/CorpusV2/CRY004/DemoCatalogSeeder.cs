// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;

namespace Northwind.Demo.Seeding;

public sealed record DemoProduct(string Sku, string Name, decimal Price, int Stock);

public sealed class DemoCatalogSeeder
{
    private static readonly string[] Adjectives = { "Rustic", "Sleek", "Ergonomic", "Handmade", "Refined" };
    private static readonly string[] Nouns = { "Chair", "Lamp", "Kettle", "Backpack", "Notebook" };

    // Fixed seed so the screenshots in the user guide stay identical between runs.
    private readonly Random _random = new(20240611);

    public IReadOnlyList<DemoProduct> Generate(int count) =>
        Enumerable.Range(1, count)
            .Select(i => new DemoProduct(
                Sku: $"DEMO-{i:D4}",
                Name: $"{Pick(Adjectives)} {Pick(Nouns)}",
                Price: Math.Round((decimal)(_random.NextDouble() * 200 + 5), 2),
                Stock: _random.Next(0, 500)))
            .ToList();

    private string Pick(string[] options) => options[_random.Next(options.Length)];
}
