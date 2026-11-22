// EXPECT: NONE
using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Corpus.Cry004.CsprngTokenWithRandomBackoff
{
    public static class TokenClient
    {
        // The token comes from the CSPRNG. System.Random is used in the same
        // file only for retry jitter, which is not security-sensitive.
        public static string NewToken() =>
            Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        public static async Task<string> FetchWithRetryAsync(Func<string, Task<string>> send, CancellationToken ct)
        {
            string token = NewToken();
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    return await send(token);
                }
                catch (Exception) when (attempt < 5)
                {
                    int jitterMs = Random.Shared.Next(50, 250);
                    await Task.Delay(attempt * 200 + jitterMs, ct);
                }
            }
        }
    }
}
