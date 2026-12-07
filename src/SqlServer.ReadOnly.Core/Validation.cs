using System.Text.RegularExpressions;

namespace SqlServer.ReadOnly.Core;

/// <summary>
/// Input validation for caller-supplied identifiers. This is defense-in-depth, not the
/// security boundary — the boundary is that identifiers are always passed as query
/// parameters and resolved via catalog-view lookups, never concatenated into SQL text.
/// </summary>
public static class Validation
{
    // SQL Server regular identifier rules, deliberately conservative (no brackets, no quotes,
    // no spaces) since legitimate schema/object names in a well-run enterprise database do not
    // need them, and rejecting them removes an entire class of malformed input up front.
    private static readonly Regex IdentifierPattern = new(
        @"^[A-Za-z_][A-Za-z0-9_$#]{0,127}$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static bool IsValidIdentifier(string? value)
        => !string.IsNullOrEmpty(value) && IdentifierPattern.IsMatch(value);

    public static bool IsValidSearchPattern(string? value, int maxLength = 200)
        => !string.IsNullOrWhiteSpace(value) && value.Length <= maxLength;

    public const int MaxDefinitionLength = 200_000;
    public const int MaxSnippetLength = 500;
    public const int MaxSearchHits = 50;
    public const int MaxDiffLines = 200;
}
