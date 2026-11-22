using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace CryptoScan.Core.Rules.Analysis;

/// <summary>Argüman düğümünü, çözümlenmiş metodun parametre sembolüne bağlar.</summary>
public static class ArgumentBinding
{
    /// <summary>
    /// <paramref name="argument"/> hangi parametreye gidiyor? Adlandırılmış argümanlar
    /// (<c>name: "MD5"</c>) ad üzerinden, diğerleri konum üzerinden eşlenir;
    /// <c>params</c> dizisine düşen fazla argümanlar son parametreye bağlanır.
    /// </summary>
    public static IParameterSymbol? Parameter(IMethodSymbol method, ArgumentSyntax argument)
    {
        if (argument.NameColon?.Name.Identifier.ValueText is { } namedArgument)
        {
            foreach (var parameter in method.Parameters)
            {
                if (string.Equals(parameter.Name, namedArgument, StringComparison.Ordinal))
                {
                    return parameter;
                }
            }

            return null;
        }

        if (argument.Parent is not BaseArgumentListSyntax list)
        {
            return null;
        }

        var index = list.Arguments.IndexOf(argument);
        if (index < 0 || method.Parameters.Length == 0)
        {
            return null;
        }

        if (index < method.Parameters.Length)
        {
            return method.Parameters[index];
        }

        var last = method.Parameters[^1];
        return last.IsParams ? last : null;
    }
}
