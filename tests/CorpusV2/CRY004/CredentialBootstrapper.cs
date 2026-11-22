using System;
using System.Linq;

namespace Woodgrove.Ops.Bootstrap;

public sealed record ServiceAccount(string Name, string InitialPassword, bool MustChangeOnFirstLogin);

public sealed class CredentialBootstrapper
{
    private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
    private readonly Random _rng;

    public CredentialBootstrapper(Random rng = null) => _rng = rng ?? new Random();

    public ServiceAccount Provision(string name, int length = 20) =>
        new(name,
            new string(Enumerable.Range(0, length)
                // EXPECT: CRY004
                .Select(_ => Alphabet[_rng.Next(Alphabet.Length)])
                .ToArray()),
            MustChangeOnFirstLogin: true);
}
