using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text;
using Identity.Domain.Text;

namespace Identity.Domain.Accounts;

public static class EmailAddress
{
    public const int MaximumLength = 254;

    private const int MaximumInputLength = 1024;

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

    private static bool IsInvisible(char character) =>
        char.IsControl(character) || char.GetUnicodeCategory(character) == UnicodeCategory.Format;
}
