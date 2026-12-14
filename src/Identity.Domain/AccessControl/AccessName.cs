namespace Identity.Domain.AccessControl;

public static class AccessName
{
    public const int MinimumLength = 2;
    public const int MaximumLength = 64;

    public static bool IsValid(string? name) =>
        name is { Length: >= MinimumLength and <= MaximumLength }
        && char.IsAsciiLetterLower(name[0])
        && name.All(character => char.IsAsciiLetterLower(character)
            || char.IsAsciiDigit(character)
            || character is '_' or '.' or ':' or '-');
}
