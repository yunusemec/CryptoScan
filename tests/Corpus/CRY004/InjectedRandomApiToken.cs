using System;

namespace Corpus.Cry004.InjectedRandomApiToken
{
    public sealed class ApiKeyIssuer
    {
        private const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

        // Dependency-injected generator: type is only visible in the ctor signature.
        private readonly Random _source;

        public ApiKeyIssuer(Random source) => _source = source;

        public string IssueApiKey(int length = 40)
        {
            char[] chars = new char[length];
            for (int i = 0; i < chars.Length; i++)
            {
                // EXPECT: CRY004
                chars[i] = Alphabet[_source.Next(Alphabet.Length)];
            }
            return "ak_" + new string(chars);
        }
    }
}
