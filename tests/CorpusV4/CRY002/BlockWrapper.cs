using System;
using System.Security.Cryptography;

namespace TransportWire.Frames
{
    public static class BlockWrapper
    {
        public static byte[] SealFixedFrame(this ReadOnlySpan<byte> plaintext, byte[] sessionKey)
        {
            using var aes = Aes.Create();
            aes.Key = sessionKey;
            return aes.EncryptEcb(plaintext, PaddingMode.PKCS7);
        }
    }
}
