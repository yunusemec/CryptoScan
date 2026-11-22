using System;
using System.Security.Cryptography;

namespace Corpus.Cry005.AsymmetricSignerFactory
{
    public enum SignerKind { Default, Legacy }

    public static class SignerFactory
    {
        // Returns the abstract base type; the concrete algorithm is hidden here.
        public static AsymmetricAlgorithm Create(SignerKind kind) => kind switch
        {
            // EXPECT: CRY005
            SignerKind.Legacy => DSA.Create(2048),
            // EXPECT: CRY005
            _ => RSA.Create(2048),
        };
    }

    public sealed class DocumentStamp
    {
        public byte[] Stamp(byte[] doc, SignerKind kind)
        {
            using AsymmetricAlgorithm algo = SignerFactory.Create(kind);
            return algo switch
            {
                RSA r => r.SignData(doc, HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
                DSA d => d.SignData(doc, HashAlgorithmName.SHA256),
                _ => throw new NotSupportedException(),
            };
        }
    }
}
