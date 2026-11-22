using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace AdventureWorks.Accounts.Recovery;

public sealed class RecoveryCodeMinter
{
    private static readonly char[] Symbols = "23456789ABCDEFGHJKMNPQRSTVWXYZ".ToCharArray();

    public IReadOnlyList<string> Mint(int count = 10) =>
        Enumerable.Range(0, count).Select(_ => Format(Draw())).ToList();

    private static char[] Draw() =>
        // EXPECT: CRY004
        Random.Shared.GetItems(Symbols, 10);

    private static string Format(char[] chars) => $"{new string(chars, 0, 5)}-{new string(chars, 5, 5)}";

    public static string StorageHash(string code) =>
        Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(code.Replace("-", "", StringComparison.Ordinal))));
}
