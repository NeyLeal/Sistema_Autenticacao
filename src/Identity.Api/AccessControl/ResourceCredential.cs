using System.Net.Http.Headers;
using System.Text;

namespace Identity.Api.AccessControl;

internal sealed record ResourceCredential(string ClientId, string Secret)
{
    private const string BasicScheme = "Basic";
    private const int MaximumLength = 1024;
    private const char Separator = ':';

    public override string ToString() => nameof(ResourceCredential);

    public static ResourceCredential? Read(string? header)
    {
        if (header is null
            || header.Length > MaximumLength
            || !AuthenticationHeaderValue.TryParse(header, out var parsed)
            || !BasicScheme.Equals(parsed.Scheme, StringComparison.OrdinalIgnoreCase)
            || parsed.Parameter is not { Length: > 0 } encoded)
        {
            return null;
        }

        var bytes = new byte[encoded.Length];

        if (!Convert.TryFromBase64String(encoded, bytes, out var written))
        {
            return null;
        }

        var pair = Encoding.UTF8.GetString(bytes, 0, written);
        var separator = pair.IndexOf(Separator, StringComparison.Ordinal);

        return separator > 0 && separator < pair.Length - 1
            ? new ResourceCredential(
                Uri.UnescapeDataString(pair[..separator]),
                Uri.UnescapeDataString(pair[(separator + 1)..]))
            : null;
    }
}
