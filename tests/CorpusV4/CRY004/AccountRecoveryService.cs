using System;
using System.Collections.Generic;

namespace AccountPortal.Recovery
{
    public interface IRecoveryCodeStore
    {
        void SaveCode(string userId, string recoveryCode, DateTimeOffset expiresAt);
    }

    public sealed class AccountRecoveryService
    {
        private static readonly char[] Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789".ToCharArray();
        private readonly IRecoveryCodeStore _store;

        public AccountRecoveryService(IRecoveryCodeStore store)
        {
            _store = store ?? throw new ArgumentNullException(nameof(store));
        }

        public string IssueRecoveryCode(string userId)
        {
            char[] picked = Random.Shared.GetItems(Alphabet, 10);
            string code = new string(picked);
            _store.SaveCode(userId, code, DateTimeOffset.UtcNow.AddMinutes(30));
            return code;
        }
    }
}
