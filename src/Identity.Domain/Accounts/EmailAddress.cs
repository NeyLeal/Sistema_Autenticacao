using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using Identity.Domain.Text;

namespace Identity.Domain.Accounts;

public static class EmailAddress
{
    public const int MaximumLength = 254;

    private const int MaximumInputLength = 1024;
    private const char At = '@';
    private const char Dot = '.';

    private static readonly SearchValues<char> AddressDelimiters = SearchValues.Create(",;:<>()[]\\\"");

    public static bool TryNormalize(string? input, [NotNullWhen(true)] out string? email)
    {
        email = null;

        if (input is null || input.Length > MaximumInputLength || !UnicodeText.IsWellFormed(input))
        {
            return false;
        }

        var candidate = input.Trim().Normalize(NormalizationForm.FormC);

        if (candidate.Length is 0 or > MaximumLength || candidate.Any(IsInvisible))
        {
            return false;
        }

        email = candidate;
        return true;
    }

    public static bool TryNormalizeDeliverable(string? input, [NotNullWhen(true)] out string? email)
    {
        email = null;

        if (!TryNormalize(input, out var candidate) || !IsSingleAddress(candidate))
        {
            return false;
        }

        email = candidate;
        return true;
    }

    private static bool IsSingleAddress(string candidate)
    {
        var separator = candidate.IndexOf(At);

        return separator > 0
            && separator == candidate.LastIndexOf(At)
            && !candidate.AsSpan().ContainsAny(AddressDelimiters)
            && !candidate.Any(char.IsWhiteSpace)
            && candidate[(separator + 1)..].Split(Dot).All(label => label.Length > 0);
    }

    private static bool IsInvisible(char character) =>
        char.IsControl(character) || char.GetUnicodeCategory(character) == UnicodeCategory.Format;
}
