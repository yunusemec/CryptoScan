using System;
using System.Security.Cryptography;

namespace LegalArchive.Notary
{
    public interface INotarySigner
    {
        byte[] SignEntry(byte[] entryBytes, string profile);
    }

    public sealed class AuditNotary : INotarySigner
    {
        public byte[] SignEntry(byte[] entryBytes, string profile)
        {
            using AsymmetricAlgorithm alg = CreateForProfile(profile);
            if (alg is DSA dsa)
            {
                return dsa.SignData(entryBytes, HashAlgorithmName.SHA256);
            }

            throw new NotSupportedException($"Unsupported notary profile: {profile}");
        }

        private static AsymmetricAlgorithm CreateForProfile(string profile) => profile switch
        {
            "federal-v1" => DSA.Create(2048),
            _ => throw new ArgumentOutOfRangeException(nameof(profile))
        };
    }
}
