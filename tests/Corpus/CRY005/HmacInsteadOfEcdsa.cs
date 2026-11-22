// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry005.HmacInsteadOfEcdsa
{
    /// <summary>
    /// Message authentication between internal services. Replaces the former
    /// ECDsa signatures with HMAC-SHA256 under a key supplied by the caller.
    /// </summary>
    public sealed class MessageAuthenticator
    {
        private readonly byte[] _key;
        private readonly bool _ecdsaCompatMode;

        public MessageAuthenticator(byte[] key, bool ecdsaCompatMode = false)
        {
            _key = key;
            _ecdsaCompatMode = ecdsaCompatMode;
        }

        public byte[] Sign(byte[] message)
        {
            byte[] mac = HMACSHA256.HashData(_key, message);
            return _ecdsaCompatMode ? PadToEcdsaP256Length(mac) : mac;
        }

        public bool Verify(byte[] message, byte[] rsaOrEcdsaStyleSignature) =>
            CryptographicOperations.FixedTimeEquals(Sign(message), rsaOrEcdsaStyleSignature);

        private static byte[] PadToEcdsaP256Length(byte[] mac)
        {
            byte[] padded = new byte[64];
            mac.CopyTo(padded, 0);
            return padded;
        }
    }
}
