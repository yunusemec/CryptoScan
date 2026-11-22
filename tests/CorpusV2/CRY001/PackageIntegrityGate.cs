// EXPECT: NONE
using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace Northwind.Supply.Packages;

public sealed record PackageRef(string Name, string Sha1Commit, string Sha256Digest);

public sealed class PackageIntegrityGate
{
    // Git object ids are SHA-1 strings. We only use them to show which source revision a
    // package was built from; they never take part in an integrity decision.
    public static bool LooksLikeSha1(string commit) =>
        commit is { Length: 40 } && commit.All(Uri.IsHexDigit);

    public string DescribeSource(PackageRef pkg) =>
        LooksLikeSha1(pkg.Sha1Commit)
            ? $"{pkg.Name} @ {pkg.Sha1Commit[..12]}"
            : $"{pkg.Name} @ (unknown revision)";

    public bool Admit(PackageRef pkg, Stream content)
    {
        byte[] actual = SHA256.HashData(content);
        byte[] expected = Convert.FromHexString(pkg.Sha256Digest);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
