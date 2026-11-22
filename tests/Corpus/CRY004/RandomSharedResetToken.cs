using System;
using System.Text;

namespace Corpus.Cry004.RandomSharedResetToken
{
    public static class PasswordResetTokens
    {
        public static string NewToken()
        {
            var sb = new StringBuilder();
            for (int i = 0; i < 6; i++)
            {
                // EXPECT: CRY004
                sb.Append(Random.Shared.Next(0, 10));
            }
            return sb.ToString();
        }
    }
}
