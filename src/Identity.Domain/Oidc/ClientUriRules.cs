using System.Net;

namespace Identity.Domain.Oidc;

public static class ClientUriRules
{
    public const int MaximumLength = 2000;

    public static bool IsAcceptable(string? value, bool allowLoopbackHttp)
    {
        if (string.IsNullOrEmpty(value)
            || value.Length > MaximumLength
            || value.Any(character => char.IsControl(character) || char.IsWhiteSpace(character) || character is '\\' or '*')
            || !Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || uri.Fragment.Length != 0
            || value.Contains('#', StringComparison.Ordinal)
            || uri.UserInfo.Length != 0
            || uri.Host.Length == 0)
        {
            return false;
        }

        if (uri.Scheme == Uri.UriSchemeHttps)
        {
            return true;
        }

        return uri.Scheme == Uri.UriSchemeHttp
            && allowLoopbackHttp
            && IPAddress.TryParse(uri.Host.Trim('[', ']'), out var address)
            && IPAddress.IsLoopback(address);
    }
}
