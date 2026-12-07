using System.Text.RegularExpressions;
using SqlServer.ReadOnly.Core.Security;

namespace SqlServer.ReadOnly.Infrastructure.Security;

/// <summary>
/// Conservative, regex-based redaction of secret-shaped substrings in SQL definitions
/// returned to the caller (e.g. a stored procedure that embeds a linked-server password or
/// an API key as a literal). This is best-effort: it recognizes common shapes (connection
/// string keywords, bearer tokens, cloud access-key prefixes) but cannot detect arbitrary or
/// obfuscated secrets. Callers must still treat all returned definitions as potentially
/// containing proprietary or sensitive content — see docs/SECURITY.md.
/// </summary>
public sealed class SecretRedactor : ISecretRedactor
{
    private static readonly (Regex Pattern, string Label)[] Patterns =
    [
        (new Regex(@"(?i)\b(password|pwd)\s*=\s*[^;'""\s]+", RegexOptions.Compiled), "password="),
        (new Regex(@"(?i)\bAuthorization:\s*Bearer\s+[A-Za-z0-9\-_\.]+", RegexOptions.Compiled), "Authorization: Bearer"),
        (new Regex(@"(?i)\b(secret|apikey|api_key|access_key)\s*[:=]\s*[^;'""\s]+", RegexOptions.Compiled), "secret="),
        (new Regex(@"\bAKIA[0-9A-Z]{16}\b", RegexOptions.Compiled), "AWS access key"),
        (new Regex(@"(?i)\bData Source\s*=\s*[^;]+;.*?\b(password|pwd)\s*=\s*[^;'""\s]+", RegexOptions.Compiled), "connection string"),
    ];

    public string Redact(string text)
    {
        var result = text;
        foreach (var (pattern, label) in Patterns)
        {
            result = pattern.Replace(result, $"[REDACTED:{label}]");
        }

        return result;
    }
}
