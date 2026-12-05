// EXPECT: NONE
using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry004.RandomOtpGeneratorNs
{
    public interface IOtpGenerator
    {
        string Next(int digits = 6);
    }

    /// <summary>Random one-time passwords backed by the OS CSPRNG.</summary>
    public sealed class RandomOtpGenerator : IOtpGenerator
    {
        public string Next(int digits = 6)
        {
            if (digits is < 4 or > 9)
                throw new ArgumentOutOfRangeException(nameof(digits));

            int upper = (int)Math.Pow(10, digits);
            int value = RandomNumberGenerator.GetInt32(0, upper);
            return value.ToString(new string('0', digits));
        }

        public static string RecoveryPhrase(ReadOnlySpan<string> wordList, int words = 6) =>
            string.Join('-', RandomNumberGenerator.GetItems(wordList, words));
    }
}
