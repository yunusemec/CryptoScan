// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Text.Json;

namespace CorpusV3.Cry005.JwtHeaderGuardNs
{
    public sealed class TokenRejectedException : Exception
    {
        public TokenRejectedException(string reason) : base(reason) { }
    }

    public static class JwtHeaderGuard
    {
        private static readonly HashSet<string> Allowed = new(StringComparer.Ordinal) { "HS256", "HS512" };

        private static readonly HashSet<string> Asymmetric = new(StringComparer.Ordinal)
        {
            "RS256", "RS384", "PS256", "ES256", "ES384", "EdDSA",
        };

        public static string RequireSymmetricAlg(string headerJson)
        {
            using JsonDocument doc = JsonDocument.Parse(headerJson);
            string alg = doc.RootElement.TryGetProperty("alg", out var a) ? a.GetString() ?? "" : "";

            if (Asymmetric.Contains(alg))
                throw new TokenRejectedException($"Asymmetric algorithm '{alg}' (RSA/ECDSA) is not accepted by this API.");
            if (!Allowed.Contains(alg))
                throw new TokenRejectedException($"Unsupported alg '{alg}'.");
            return alg;
        }
    }
}
