using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace ClearingHouse.Blocks
{
    public interface IBlockReader
    {
        IEnumerable<byte[]> UnpackBlocks(IEnumerable<byte[]> ciphertextBlocks, byte[] key);
    }

    public sealed class LedgerBlockReader : IBlockReader
    {
        public IEnumerable<byte[]> UnpackBlocks(IEnumerable<byte[]> ciphertextBlocks, byte[] key)
        {
            using var aes = Aes.Create();
            aes.Key = key;

            foreach (byte[] block in ciphertextBlocks)
            {
                yield return aes.DecryptEcb(block, PaddingMode.None);
            }
        }
    }
}
