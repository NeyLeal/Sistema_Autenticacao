namespace Identity.Domain.Oidc;

public static class AuthorizationReturnPath
{
    public const string Prefix = "/connect/authorize?";
    public const int MaximumLength = 4096;

    public static bool IsValid(string? value)
    {
        if (string.IsNullOrEmpty(value)
            || value.Length > MaximumLength
            || !value.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        string decoded;

        try
        {
            decoded = Uri.UnescapeDataString(value);
        }
        catch (UriFormatException)
        {
            return false;
        }

        return decoded.StartsWith(Prefix, StringComparison.Ordinal)
            && !decoded.Any(character => char.IsControl(character) || character == '\\');
    }
}
