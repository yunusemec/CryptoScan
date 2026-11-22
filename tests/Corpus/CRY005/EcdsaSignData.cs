using System;
using System.Security.Cryptography;

namespace Corpus.Cry005.EcdsaSignData
{
    public static class ReleaseSigner
    {
        public static byte[] Sign(byte[] artifact)
        {
            // EXPECT: CRY005
            using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            return ecdsa.SignData(artifact, HashAlgorithmName.SHA384);
        }
    }
}
