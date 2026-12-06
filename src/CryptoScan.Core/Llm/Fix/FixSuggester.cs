using System.Text.Json;
using CryptoScan.Core.Model;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Text;

namespace CryptoScan.Core.Llm.Fix;

/// <summary>Bir bulgu için düzeltilecek üye: hangi metin, hangi aralıkta.</summary>
/// <remarks>Aynı üyedeki birden çok bulgu tek istekte sorulur (<see cref="FixSuggester.Combine"/>).</remarks>
public sealed record FixTarget(
    IReadOnlyList<Finding> Findings,
    TextSpan MemberSpan,
    string MemberText,
    IReadOnlyList<string> ReportedLines,
    int MemberStartLine,
    string Usings)
{
    public Finding Finding => Findings[0];
}

/// <summary>Modelin önerdiği düzeltme.</summary>
public sealed record FixProposal(string Explanation, string Code);

/// <summary>
/// M4(b), K-37: bulgunun bulunduğu üyeyi (metot, özellik, alan, yapıcı) yerel modele
/// verip düzeltilmiş üyeyi ister. Öneri <see cref="FixVerifier"/> ile doğrulanmadan
/// kullanıcıya "doğrulanmış" diye gösterilmez.
/// </summary>
public static class FixSuggester
{
    /// <summary>Bu satırdan uzun üyeler sorulmaz (4 GB GPU'da bağlam ve süre sınırı).</summary>
    public const int MaxMemberLines = 80;

    /// <summary>Düzeltme önerisi üretilen kurallar. CRY005 (kuantum sonrası geçiş) .NET 8'de API karşılığı olmadığı için yalnızca envanter/öneri metniyle kalır.</summary>
    public static readonly IReadOnlySet<string> FixableRules = new HashSet<string>(StringComparer.Ordinal) { "CRY001", "CRY002", "CRY003", "CRY004" };

    public const string Version = "f8";

    // İstem geçmişi (v1 ilk 5 hedefte denendi):
    // f1/f2 kod tek bir JSON dizesinde: 9 sn/öneri ama kaçış karakterlerinde bozuk kod ("SHA25  .Create()").
    // f3 serbest metin + ```csharp bloğu: biçim kısıtı olmayınca qwen3 düşünmeye kaçtı, 5/5 jeton sınırında kesildi.
    // f4 JSON şeması korunur, kod satır dizisi (satır sonu kaçışı yok), kod gerekçeden önce: 7 sn ama 3/6 yanıtta yalnızca imza satırı.
    // f5 f4 + somut biçim örneği: 3/12; çoğu hata son "}" satırının eksikliği, bazı jetonlar bozuk ("A.ES").
    // f6 f5 + sondaki eksik kapanış parantezini tamamlama (CloseUnbalanced); istem aynı. qwen3:4b 5/12, qwen2.5-coder:3b 7/12;
    //    qwen3 yapılandırılmış çıktıda jeton bozuyor ("byte: data"), coder bozmuyor: düzeltmede coder kullanılır.
    // f7 f6 + CRY002/CRY003 yönergesinde .NET 8 API'leri, çözmede IV'nin girdiden okunması, alan için tek ifade.
    //    v1 tam koşu: coder 19/31, qwen3 17/31; CRY002'de dört hata LINQ Concat (dosyada using System.Linq yok).
    // f8 f7 + dizi birleştirmede LINQ yerine Buffer.BlockCopy, const -> static readonly izni. DONDURULDU.
    //    İstem yalnızca v1 üzerinde ayarlandı; v2–v4 ayar için kullanılmadı (K-37).
    private const string System =
        "You are a careful C# security engineer. You fix only the reported problems and keep everything else as it is. "
        + "Answer with a single JSON object and nothing else.";

    private const string Schema =
        """{"type":"object","properties":{"code_lines":{"type":"array","items":{"type":"string"}},"why":{"type":"string"}},"required":["code_lines","why"]}""";

    /// <summary>Üretilecek jeton üst sınırı: üye uzunluğuna göre, takılan çalıştırıcıyı da sınırlar.</summary>
    private static int MaxTokens(FixTarget target) => Math.Clamp(target.MemberText.Length / 2 + 256, 384, 2048);

    /// <summary>Bulgunun üyesini bulur; üye yoksa, çok uzunsa ya da kural düzeltilemiyorsa null.</summary>
    public static FixTarget? Target(SyntaxTree tree, Finding finding, CancellationToken cancellationToken = default)
    {
        if (!FixableRules.Contains(finding.RuleId))
        {
            return null;
        }

        var text = tree.GetText(cancellationToken);
        if (finding.Line < 1 || finding.Line > text.Lines.Count)
        {
            return null;
        }

        var position = text.Lines[finding.Line - 1].Start + Math.Max(0, finding.Column - 1);
        var root = tree.GetRoot(cancellationToken);
        var node = root.FindToken(Math.Min(position, Math.Max(0, root.FullSpan.End - 1))).Parent;

        var member = node?.AncestorsAndSelf().FirstOrDefault(candidate =>
            candidate is BaseMethodDeclarationSyntax or BasePropertyDeclarationSyntax or BaseFieldDeclarationSyntax);
        if (member is null)
        {
            return null;
        }

        var span = member.Span;
        var startLine = text.Lines.GetLineFromPosition(span.Start).LineNumber + 1;
        var endLine = text.Lines.GetLineFromPosition(span.End).LineNumber + 1;
        if (endLine - startLine + 1 > MaxMemberLines)
        {
            return null;
        }

        // Takma adlar (using Cipher = ...TripleDES) üyeden görünmez; modele dosyanın using yönergeleri de verilir.
        var usings = string.Join('\n', root.DescendantNodes(descendIntoChildren: node => node is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax)
            .OfType<UsingDirectiveSyntax>()
            .Select(directive => directive.ToString().Trim()));

        return new FixTarget(
            new[] { finding },
            span,
            text.ToString(span),
            new[] { text.Lines[finding.Line - 1].ToString().Trim() },
            startLine,
            usings);
    }

    /// <summary>Aynı üyeye düşen hedefleri birleştirir: üye bir kez sorulur, bütün bulguları birlikte düzeltilmeli.</summary>
    public static IReadOnlyList<FixTarget> Combine(IEnumerable<FixTarget> targets)
        => targets
            .GroupBy(target => (target.Finding.File, target.MemberSpan))
            .Select(group => group.Count() == 1
                ? group.First()
                : group.First() with
                {
                    Findings = group.SelectMany(target => target.Findings).ToArray(),
                    ReportedLines = group.SelectMany(target => target.ReportedLines).ToArray(),
                })
            .ToArray();

    public static LlmRequest Request(FixTarget target) => new(System, Prompt(target), Schema, MaxTokens(target));

    /// <summary>JSON yanıtı (code_lines ya da eski code alanı) okur; JSON değilse ilk kod bloğunu alır.</summary>
    public static FixProposal? Parse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        var text = raw.Replace("\r\n", "\n").Trim();
        if (text.StartsWith('{') && TryParseJson(text) is { } fromJson)
        {
            return fromJson;
        }

        var fence = text.IndexOf("```", StringComparison.Ordinal);
        if (fence < 0)
        {
            return text.Contains('(') ? new FixProposal(string.Empty, text) : null;
        }

        var codeStart = text.IndexOf('\n', fence);
        var fenceEnd = codeStart < 0 ? -1 : text.IndexOf("```", codeStart, StringComparison.Ordinal);
        if (codeStart < 0 || fenceEnd < 0)
        {
            return null;
        }

        var code = text[(codeStart + 1)..fenceEnd].Trim();
        var rest = text[(fenceEnd + 3)..].Trim();
        var explanation = rest.StartsWith("Why:", StringComparison.OrdinalIgnoreCase) ? rest[4..].Trim() : rest;
        return code.Length == 0 ? null : new FixProposal(explanation.Split('\n')[0].Trim(), code);
    }

    /// <summary>
    /// Satır dizisi yanıtlarında model sık sık son "}" satırını yazmadan diziyi kapatıyor (v1 denemesinde 3/12).
    /// Yalnızca sondaki eksik kapanış parantezleri tamamlanır; başka onarım yapılmaz, kod içeriğine dokunulmaz.
    /// </summary>
    public static string CloseUnbalanced(string code)
    {
        var tokens = SyntaxFactory.ParseTokens(code).ToArray();
        var missing = tokens.Count(t => t.IsKind(SyntaxKind.OpenBraceToken)) - tokens.Count(t => t.IsKind(SyntaxKind.CloseBraceToken));
        return missing is > 0 and <= 3 ? code + string.Concat(Enumerable.Repeat("\n}", missing)) : code;
    }

    private static FixProposal? TryParseJson(string text)
    {
        try
        {
            using var document = JsonDocument.Parse(text);
            var root = document.RootElement;
            string? code = null;
            if (root.TryGetProperty("code_lines", out var lines) && lines.ValueKind == JsonValueKind.Array)
            {
                code = string.Join('\n', lines.EnumerateArray().Where(l => l.ValueKind == JsonValueKind.String).Select(l => l.GetString()));
            }
            else if (root.TryGetProperty("code", out var codeElement) && codeElement.ValueKind == JsonValueKind.String)
            {
                code = codeElement.GetString();
            }

            code = code?.Trim();
            if (string.IsNullOrEmpty(code))
            {
                return null;
            }

            if (code.StartsWith("```", StringComparison.Ordinal))
            {
                return Parse(code);
            }

            var explanation = new[] { "why", "explanation" }
                .Select(name => root.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString()!.Trim() : null)
                .FirstOrDefault(value => value is not null) ?? string.Empty;
            return new FixProposal(explanation, CloseUnbalanced(code));
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Guidance(string ruleId) => ruleId switch
    {
        "CRY001" => "Replace the broken algorithm: MD5/SHA1 hashing -> SHA256 (or SHA512); HMACMD5/HMACSHA1 -> HMACSHA256; "
                    + "DES/TripleDES/RC2 encryption -> Aes (DES.Create() becomes Aes.Create(); AesGcm is not a SymmetricAlgorithm and has no Create()); HashAlgorithmName.SHA1/MD5 -> HashAlgorithmName.SHA256. Adjust buffer sizes if a fixed output length was assumed.",
        "CRY002" => "Do not use ECB. Encrypting: use CipherMode.CBC with a fresh random IV (RandomNumberGenerator.GetBytes(16)) and return "
                    + "the IV followed by the ciphertext. Decrypting: do not invent a new IV; read the IV from the first 16 bytes of the input "
                    + "(or from an iv parameter if there is one) and decrypt the rest. .NET 8 one-shot APIs: aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7) "
                    + "and aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7). There is no Aes.Encrypt or Aes.Decrypt method, and RandomNumberGenerator "
                    + "is abstract (use its static methods).",
        "CRY003" => "Do not embed key material in source code. Read the secret at run time (for example System.Environment.GetEnvironmentVariable "
                    + "with a clear exception when it is missing), or take it as a parameter. A buffer that is never filled must be filled with "
                    + "System.Security.Cryptography.RandomNumberGenerator.Fill(...) before use. A field must stay a field with a single initializer "
                    + "expression, for example Convert.FromBase64String(Environment.GetEnvironmentVariable(\"NAME\") "
                    + "?? throw new InvalidOperationException(\"NAME is not set\")).",
        "CRY004" => "Replace System.Random for this value with System.Security.Cryptography.RandomNumberGenerator: GetInt32(min, max) for numbers, "
                    + "GetBytes/Fill for bytes, GetItems/GetString (in .NET 8) for picking characters. Keep non-security uses of Random unchanged.",
        _ => string.Empty,
    };

    private static string Prompt(FixTarget target)
    {
        var reported = string.Join('\n', target.Findings.Select((finding, index) =>
            $"    [{finding.RuleId}] {target.ReportedLines[index]}\n        analyzer: {finding.Message}"));
        var guidance = string.Join('\n', target.Findings.Select(finding => finding.RuleId).Distinct()
            .Select(ruleId => $"- {ruleId}: {Guidance(ruleId)}"));
        var usings = string.IsNullOrWhiteSpace(target.Usings) ? "(none)" : target.Usings;

        return $$"""
        A static analyzer reported cryptography problems in the C# member below.
        Reported lines:
        {{reported}}

        How to fix:
        {{guidance}}

        The file has these using directives (aliases matter: an alias may name a broken algorithm):
        {{usings}}

        Rewrite the whole member so that every reported problem is fixed. Rules:
        - Return the complete member, not a fragment and not the whole class.
        - Keep the member's name, parameters, return type, modifiers and attributes
          (exception: a const that must be read at run time becomes static readonly).
        - Keep all other behaviour unchanged. Do not add new members, classes or using directives;
          write fully qualified names such as System.Security.Cryptography.RandomNumberGenerator.
        - Extension methods such as Concat or ToArray need a using directive the file may not have;
          to join arrays, allocate the result and use Buffer.BlockCopy or Array.Copy.
        - The code must compile on .NET 8 with only the base class library.

        Member:
        ```csharp
        {{target.MemberText}}
        ```

        Respond as JSON. "code_lines" holds the complete rewritten member, one array element per source line,
        from the signature to the final closing brace. Example of the shape (not of the content):
        {"code_lines": ["public int Sum(int a, int b)", "{", "    var total = a + b;", "    return total;", "}"], "why": "<one sentence>"}
        """;
    }
}
