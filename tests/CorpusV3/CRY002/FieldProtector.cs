using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry002.FieldProtectorNs
{
    public abstract class FieldProtectorBase
    {
        protected virtual CipherMode Mode => CipherMode.CBC;

        public byte[] Protect(byte[] key, byte[] value)
        {
            using var aes = Aes.Create();
            aes.Key = key;
            aes.Mode = Mode;
            aes.GenerateIV();
            using var t = aes.CreateEncryptor();
            byte[] cipher = t.TransformFinalBlock(value, 0, value.Length);
            return Combine(aes.IV, cipher);
        }

        private static byte[] Combine(byte[] a, byte[] b)
        {
            var r = new byte[a.Length + b.Length];
            a.CopyTo(r, 0);
            b.CopyTo(r, a.Length);
            return r;
        }
    }

    public sealed class AddressFieldProtector : FieldProtectorBase { }

    /// <summary>
    /// Search-friendly protector: equal inputs must produce equal outputs so that
    /// the column can be used in WHERE clauses.
    /// </summary>
    public sealed class SearchableFieldProtector : FieldProtectorBase
    {
        // EXPECT: CRY002
        private static readonly CipherMode Deterministic = CipherMode.ECB;

        protected override CipherMode Mode => Deterministic;
    }
}
