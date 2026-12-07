namespace Identity.Application.Accounts;

public enum AccountError
{
    InvalidEmail,
    EmailUnavailable,
    PasswordRequired,
    PasswordTooShort,
    PasswordTooLong,
    PasswordMissingUppercase,
    PasswordMissingLowercase,
    PasswordMissingSpecialCharacter,
    PasswordTooCommon,
    Rejected
}
