using System;
using System.Security.Cryptography;

namespace Corpus.Cry005.EcdhKeyAgreementHelper
{
    public sealed class Party : IDisposable
    {
        // EXPECT: CRY005
        private readonly ECDiffieHellman _ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        public ECDiffieHellmanPublicKey PublicKey => _ecdh.PublicKey;

        public byte[] DeriveSessionKey(ECDiffieHellmanPublicKey other) =>
            _ecdh.DeriveKeyFromHash(other, HashAlgorithmName.SHA256);

        public void Dispose() => _ecdh.Dispose();
    }

    public static class Handshake
    {
        public static bool Run()
        {
            using var alice = new Party();
            using var bob = new Party();
            byte[] a = alice.DeriveSessionKey(bob.PublicKey);
            byte[] b = bob.DeriveSessionKey(alice.PublicKey);
            return CryptographicOperations.FixedTimeEquals(a, b);
        }
    }
}
