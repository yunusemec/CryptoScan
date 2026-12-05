// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry002.MessageSealerNs
{
    public readonly record struct SealedMessage(byte[] Nonce, byte[] Ciphertext, byte[] Tag);

    public sealed class MessageSealer : IDisposable
    {
        private const int TagSize = 16;
        private readonly AesGcm _gcm;

        public MessageSealer(ReadOnlySpan<byte> key) => _gcm = new AesGcm(key, TagSize);

        public SealedMessage Seal(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(AesGcm.NonceByteSizes.MaxSize);
            byte[] cipher = new byte[plaintext.Length];
            byte[] tag = new byte[TagSize];
            _gcm.Encrypt(nonce, plaintext, cipher, tag, associatedData);
            return new SealedMessage(nonce, cipher, tag);
        }

        public byte[] Open(SealedMessage message, ReadOnlySpan<byte> associatedData)
        {
            byte[] plain = new byte[message.Ciphertext.Length];
            _gcm.Decrypt(message.Nonce, message.Ciphertext, message.Tag, plain, associatedData);
            return plain;
        }

        public void Dispose() => _gcm.Dispose();
    }
}
