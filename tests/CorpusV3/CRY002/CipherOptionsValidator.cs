// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace CorpusV3.Cry002.CipherOptionsValidatorNs
{
    public sealed class CipherOptions
    {
        public CipherMode Mode { get; set; } = CipherMode.CBC;
        public int KeySize { get; set; } = 256;
    }

    public static class CipherOptionsValidator
    {
        public static IReadOnlyList<string> Validate(CipherOptions options)
        {
            var errors = new List<string>();

            if (options.Mode == CipherMode.ECB)
                errors.Add("ECB mode leaks plaintext patterns and is rejected.");

            if (options.Mode is not (CipherMode.CBC or CipherMode.CFB))
                errors.Add($"Mode {options.Mode} is not supported by this host.");

            if (options.KeySize is not (128 or 192 or 256))
                errors.Add("Key size must be 128, 192 or 256 bits.");

            return errors;
        }

        public static void EnsureValid(CipherOptions options)
        {
            var errors = Validate(options);
            if (errors.Count > 0)
                throw new InvalidOperationException(string.Join(Environment.NewLine, errors));
        }
    }
}
