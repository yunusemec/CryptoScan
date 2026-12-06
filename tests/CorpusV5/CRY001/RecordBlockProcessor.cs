using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Northwind.Records.Streaming;

public abstract class BlockProcessorBase
{
    protected abstract SymmetricAlgorithm CreateAlgorithm();

    public IEnumerable<byte[]> ProcessChunks(
        IEnumerable<byte[]> chunks,
        byte[] key,
        byte[] iv)
    {
        using SymmetricAlgorithm algorithm = CreateAlgorithm();
        algorithm.Mode = CipherMode.CBC;
        algorithm.Padding = PaddingMode.PKCS7;
        algorithm.Key = key;
        algorithm.IV = iv;

        foreach (byte[] chunk in chunks)
        {
            yield return algorithm.EncryptBlock(chunk);
        }
    }
}

public sealed class TapeBlockProcessor : BlockProcessorBase
{
    protected override SymmetricAlgorithm CreateAlgorithm()
    {
        return TripleDES.Create();
    }
}

public static class SymmetricAlgorithmExtensions
{
    public static byte[] EncryptBlock(this SymmetricAlgorithm algorithm, byte[] input)
    {
        using ICryptoTransform transform = algorithm.CreateEncryptor();
        return transform.TransformFinalBlock(input, 0, input.Length);
    }
}
