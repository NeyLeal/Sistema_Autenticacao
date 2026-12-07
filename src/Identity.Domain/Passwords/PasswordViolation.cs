namespace Identity.Domain.Passwords;

public enum PasswordViolation
{
    Required,
    TooShort,
    TooLong,
    MissingUppercase,
    MissingLowercase,
    MissingSpecialCharacter,
    TooCommon
}
