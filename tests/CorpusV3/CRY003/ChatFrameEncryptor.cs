using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry003.ChatFrameEncryptorNs
{
    public sealed class ChatFrameEncryptor : IDisposable
    {
        private const int NonceSize = 12;
        private const int TagSize = 16;

        private readonly AesGcm _gcm;
        private readonly byte[] _frameNonce;
        private readonly byte[] _handshakeNonce;

        public ChatFrameEncryptor(byte[] sessionKey)
        {
            _gcm = new AesGcm(sessionKey, TagSize);

            _handshakeNonce = new byte[NonceSize];
            RandomNumberGenerator.Fill(_handshakeNonce);

            // EXPECT: CRY003
            _frameNonce = new byte[NonceSize];
        }

        public byte[] EncryptHandshake(ReadOnlySpan<byte> hello) => Encrypt(_handshakeNonce, hello);

        public byte[] EncryptFrame(ReadOnlySpan<byte> frame) => Encrypt(_frameNonce, frame);

        private byte[] Encrypt(byte[] nonce, ReadOnlySpan<byte> plaintext)
        {
            byte[] output = new byte[NonceSize + TagSize + plaintext.Length];
            nonce.CopyTo(output, 0);
            _gcm.Encrypt(
                nonce,
                plaintext,
                output.AsSpan(NonceSize + TagSize),
                output.AsSpan(NonceSize, TagSize));
            return output;
        }

        public void Dispose() => _gcm.Dispose();
    }
}
