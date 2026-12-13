using System.Diagnostics.CodeAnalysis;
using System.Text;
using Identity.Domain.Text;

namespace Identity.Domain.Passwords;

public static class PasswordRules
{
    public const int MinimumLength = 8;
    public const int MaximumLength = 128;
    public const int MaximumInputLength = 512;

    public static bool TryNormalize(string? input, [NotNullWhen(true)] out string? normalized)
    {
        normalized = null;

        if (string.IsNullOrEmpty(input) || input.Length > MaximumInputLength || !UnicodeText.IsWellFormed(input))
        {
            return false;
        }

        normalized = input.Normalize(NormalizationForm.FormC);
        return true;
    }

    public static IReadOnlyList<PasswordViolation> Check(string normalized)
    {
        var length = 0;
        var hasUppercase = false;
        var hasLowercase = false;
        var hasSpecial = false;

        foreach (var rune in normalized.EnumerateRunes())
        {
            length++;
            hasUppercase |= Rune.IsUpper(rune);
            hasLowercase |= Rune.IsLower(rune);
            hasSpecial |= !Rune.IsLetterOrDigit(rune);
        }

        List<PasswordViolation> violations = [];

        if (length < MinimumLength)
        {
            violations.Add(PasswordViolation.TooShort);
        }

        if (length > MaximumLength)
        {
            violations.Add(PasswordViolation.TooLong);
        }

        if (!hasUppercase)
        {
            violations.Add(PasswordViolation.MissingUppercase);
        }

        if (!hasLowercase)
        {
            violations.Add(PasswordViolation.MissingLowercase);
        }

        if (!hasSpecial)
        {
            violations.Add(PasswordViolation.MissingSpecialCharacter);
        }

        return violations;
    }
}
