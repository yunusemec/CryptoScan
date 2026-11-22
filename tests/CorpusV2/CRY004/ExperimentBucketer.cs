// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;

namespace Tailspin.Growth.Experiments;

public sealed record Experiment(string Key, IReadOnlyList<string> Variants);

public sealed class ExperimentBucketer
{
    private readonly Dictionary<(string Experiment, string User), string> _assignments = new();

    public string Assign(Experiment experiment, string userId)
    {
        if (_assignments.TryGetValue((experiment.Key, userId), out var existing))
            return existing;
        string[] order = experiment.Variants.ToArray();
        Random.Shared.Shuffle(order);
        return _assignments[(experiment.Key, userId)] = order[0];
    }

    public IReadOnlyDictionary<string, int> Distribution(string experimentKey) =>
        _assignments.Where(a => a.Key.Experiment == experimentKey)
                    .GroupBy(a => a.Value)
                    .ToDictionary(g => g.Key, g => g.Count());
}
