using Identity.Application.Accounts;
using Identity.Domain.Passwords;

namespace Identity.Infrastructure.Passwords;

internal sealed class AccountPasswordPolicy(CommonPasswords commonPasswords) : IAccountPasswordPolicy
{
    private readonly AccountPasswordValidator _validator = new(commonPasswords);

    public IReadOnlyList<AccountError> Check(string? password) =>
        [.. _validator.Check(password).Select(Translate)];

    private static AccountError Translate(PasswordViolation violation) => violation switch
    {
        PasswordViolation.Required => AccountError.PasswordRequired,
        PasswordViolation.Malformed => AccountError.PasswordMalformed,
        PasswordViolation.TooShort => AccountError.PasswordTooShort,
        PasswordViolation.TooLong => AccountError.PasswordTooLong,
        PasswordViolation.MissingUppercase => AccountError.PasswordMissingUppercase,
        PasswordViolation.MissingLowercase => AccountError.PasswordMissingLowercase,
        PasswordViolation.MissingSpecialCharacter => AccountError.PasswordMissingSpecialCharacter,
        PasswordViolation.TooCommon => AccountError.PasswordTooCommon,
        _ => AccountError.Rejected
    };
}
