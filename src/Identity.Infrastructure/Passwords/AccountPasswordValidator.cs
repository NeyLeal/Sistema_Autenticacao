using Identity.Domain.Passwords;
using Identity.Infrastructure.Accounts;
using Microsoft.AspNetCore.Identity;

namespace Identity.Infrastructure.Passwords;

public sealed class AccountPasswordValidator(CommonPasswords commonPasswords) : IPasswordValidator<Account>
{
    public Task<IdentityResult> ValidateAsync(UserManager<Account> manager, Account user, string? password)
    {
        var violations = Check(password);

        return Task.FromResult(violations.Count == 0
            ? IdentityResult.Success
            : IdentityResult.Failed([.. violations.Select(ToError)]));
    }

    public IReadOnlyList<PasswordViolation> Check(string? password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return [PasswordViolation.Required];
        }

        if (password.Length > PasswordRules.MaximumInputLength)
        {
            return [PasswordViolation.TooLong];
        }

        if (!PasswordRules.TryNormalize(password, out var normalized))
        {
            return [PasswordViolation.Malformed];
        }

        var violations = PasswordRules.Check(normalized);

        return commonPasswords.Contains(normalized) ? [.. violations, PasswordViolation.TooCommon] : violations;
    }

    private static IdentityError ToError(PasswordViolation violation) =>
        new() { Code = violation.ToString(), Description = violation.ToString() };
}
