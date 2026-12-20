using System;
using System.Collections.Concurrent;
using System.Linq;

namespace Adventure.Workspaces.Invites;

public sealed class WorkspaceInviteFlow
{
    private const string Pool = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private readonly Random _picker = new();
    private readonly ConcurrentDictionary<string, string> _recoveryEntries = new();

    public string IssueRecoveryEntry(string accountId)
    {
        string value = new string(
            Enumerable.Range(0, 20)
                .Select(_ => Pool[_picker.Next(Pool.Length)])
                .ToArray());

        _recoveryEntries[value] = accountId;
        return value;
    }

    public bool TryRedeemRecoveryEntry(string entry, out string? accountId)
    {
        return _recoveryEntries.TryRemove(entry, out accountId);
    }
}
