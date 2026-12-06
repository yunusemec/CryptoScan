namespace CryptoScan.Core.Llm;

/// <summary>
/// Prompt metinleri. Küçük yerel modeller İngilizce yönergede daha tutarlı olduğu
/// için metinler İngilizce. Metin değişirse <see cref="Version"/> artırılır: önbellek
/// ve ayar dosyası buna bağlı (K-33).
/// </summary>
public static class LlmPrompts
{
    public const string Version = "p2";

    public static readonly IReadOnlyCollection<string> RandomLabels = new[] { "security", "not_security", "unclear" };

    public static readonly IReadOnlyCollection<string> SecretLabels = new[] { "secret", "not_secret", "unclear" };

    public const string System =
        "You are a careful application security reviewer for C# code. "
        + "You judge only the code you are shown. Answer with a single JSON object and nothing else.";

    // Gerekçe etiketten önce istenir: küçük modelde kısa bir akıl yürütme adımı işe yarıyor.
    private const string RandomSchema =
        """{"type":"object","properties":{"reason":{"type":"string"},"label":{"type":"string","enum":["security","not_security","unclear"]}},"required":["reason","label"]}""";

    private const string SecretSchema =
        """{"type":"object","properties":{"reason":{"type":"string"},"label":{"type":"string","enum":["secret","not_secret","unclear"]}},"required":["reason","label"]}""";

    public static LlmRequest For(LlmCandidate candidate) => candidate.Question switch
    {
        LlmQuestion.WeakRandomPurpose => new LlmRequest(System, RandomPrompt(candidate), RandomSchema),
        LlmQuestion.SecretVerification => new LlmRequest(System, SecretPrompt(candidate), SecretSchema),
        _ => throw new ArgumentOutOfRangeException(nameof(candidate)),
    };

    public static IReadOnlyCollection<string> LabelsFor(LlmQuestion question)
        => question == LlmQuestion.WeakRandomPurpose ? RandomLabels : SecretLabels;

    private static string RandomPrompt(LlmCandidate candidate) =>
        $$"""
        The line marked with ">>" uses System.Random (a non-cryptographic, predictable generator):
            {{candidate.Subject}}

        Question: is the random value produced on that line used for a SECURITY-SENSITIVE purpose?
        Security-sensitive means an attacker must not be able to guess it: cryptographic keys, IVs,
        nonces, salts, passwords, password-reset or verification codes, one-time codes (OTP),
        session ids, access/refresh/API tokens, CSRF tokens, invitation or activation codes.
        NOT security-sensitive: shuffling, sampling, games, simulations, retry jitter or backoff,
        load balancing, UI or display values, test, demo or seed data (prices, quantities, names),
        non-secret identifiers.
        Follow where the value goes (assignments, return values, method names, callers).
        Answer "security" only if you can name the secret the value becomes (for example
        "the OTP code" or "the session id"). If the code does not show enough to decide,
        answer "unclear".

        Code:
        ```csharp
        {{candidate.Snippet}}
        ```

        Respond as JSON: {"reason": "<one short sentence>", "label": "security" | "not_security" | "unclear"}
        """;

    private static string SecretPrompt(LlmCandidate candidate) =>
        $$"""
        A static analyzer reported the line marked with ">>" as a HARD-CODED SECRET, meaning a
        cryptographic key, IV, salt, password or other secret value is written in the source code:
            {{candidate.Subject}}

        Question: is the value on that line really secret material?
        It is NOT a secret when the string is only the NAME or IDENTIFIER of something: a setting
        or configuration key, an environment variable name, a parameter, form field, header,
        claim or dictionary key name (for example "oauth_token_secret" or "server-passphrase"),
        a file name or path, a placeholder, a public key, or a value with no cryptographic role.
        It IS a secret when the value itself would let someone decrypt, sign, authenticate or
        derive keys (key bytes, a real password, a salt or IV used for encryption or hashing),
        including weak or all-zero values used as key material. Encoding does not change this:
        a Base64 or hex string that is decoded into key, IV or salt bytes is still secret material.
        Answer "not_secret" only when the value is clearly a name, identifier or other
        non-cryptographic value. If the code does not show enough to decide, answer "unclear".

        Code:
        ```csharp
        {{candidate.Snippet}}
        ```

        Respond as JSON: {"reason": "<one short sentence>", "label": "secret" | "not_secret" | "unclear"}
        """;
}
