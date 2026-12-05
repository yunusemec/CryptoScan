using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry002.CardTokenVaultNs
{
    public static class SymmetricExtensions
    {
        /// <summary>Encrypts a single fixed-size value; callers only pass 16-byte PAN blocks.</summary>
        public static byte[] SealBlock(this SymmetricAlgorithm algorithm, ReadOnlySpan<byte> block)
        {
            if (block.Length % (algorithm.BlockSize / 8) != 0)
                throw new ArgumentException("Input must be block aligned.", nameof(block));

            // EXPECT: CRY002
            return algorithm.EncryptEcb(block, PaddingMode.None);
        }
    }

    public sealed class CardTokenVault : IDisposable
    {
        private readonly Aes _aes;

        public CardTokenVault(byte[] dataKey)
        {
            _aes = Aes.Create();
            _aes.Key = dataKey;
        }

        public string Tokenize(ReadOnlySpan<byte> panBlock) => Convert.ToBase64String(_aes.SealBlock(panBlock));

        public void Dispose() => _aes.Dispose();
    }
}
