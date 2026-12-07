namespace Identity.Application.Accounts;

public enum AccountError
{
    InvalidEmail,
    EmailUnavailable,
    PasswordRequired,
    PasswordMalformed,
    PasswordTooShort,
    PasswordTooLong,
    PasswordMissingUppercase,
    PasswordMissingLowercase,
    PasswordMissingSpecialCharacter,
    PasswordTooCommon,
    Rejected,
    ConfirmationUnavailable
}
