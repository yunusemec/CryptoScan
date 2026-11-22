// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace Corpus.Cry002.AesGcmAuthenticated
{
    public sealed class Envelope
    {
        public byte[] Nonce { get; init; } = Array.Empty<byte>();
        public byte[] CipherText { get; init; } = Array.Empty<byte>();
        public byte[] Tag { get; init; } = Array.Empty<byte>();
    }

    public static class GcmSealer
    {
        public static Envelope Seal(byte[] key, byte[] plaintext, byte[] associatedData)
        {
            var env = new Envelope
            {
                Nonce = RandomNumberGenerator.GetBytes(12),
                CipherText = new byte[plaintext.Length],
                Tag = new byte[16],
            };
            using var gcm = new AesGcm(key, 16);
            gcm.Encrypt(env.Nonce, plaintext, env.CipherText, env.Tag, associatedData);
            return env;
        }
    }
}
