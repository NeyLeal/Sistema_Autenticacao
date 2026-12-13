namespace Identity.Domain.Passwords;

public enum PasswordViolation
{
    Required,
    Malformed,
    TooShort,
    TooLong,
    MissingUppercase,
    MissingLowercase,
    MissingSpecialCharacter,
    TooCommon
}
