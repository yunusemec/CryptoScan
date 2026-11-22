// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;

namespace Tailspin.Security.Policy;

public sealed class PolicyViolationException : Exception
{
    public PolicyViolationException(string message) : base(message) { }
}

public sealed class AlgorithmPolicyGate
{
    private static readonly Type[] Forbidden = { typeof(RSA), typeof(DSA), typeof(ECDsa), typeof(ECDiffieHellman) };
    private static readonly string[] ForbiddenNames = { "RSA", "DSA", "ECDSA", "ECDH" };

    public void Enforce(object algorithm)
    {
        Type type = algorithm?.GetType() ?? throw new ArgumentNullException(nameof(algorithm));
        if (Forbidden.Any(f => f.IsAssignableFrom(type)))
            throw new PolicyViolationException($"{type.Name} is not quantum-resistant and is blocked by policy.");
    }

    public bool IsAllowedName(string algorithmName) =>
        !ForbiddenNames.Any(n => algorithmName.StartsWith(n, StringComparison.OrdinalIgnoreCase));

    public IEnumerable<string> Filter(IEnumerable<string> requested) => requested.Where(IsAllowedName);
}
