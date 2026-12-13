using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Identity.Domain.Oidc;

namespace Identity.Application.Oidc;

public sealed record ClientRegistrationRequest(
    string? ClientId,
    string? DisplayName,
    bool Confidential,
    bool AllowRefresh,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    bool IsResource = false,
    IReadOnlyList<string>? Audiences = null,
    IReadOnlyList<string>? ServiceScopes = null);

public sealed record NewClient(
    string ClientId,
    string DisplayName,
    string? Secret,
    bool AllowRefresh,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    bool IsResource,
    IReadOnlyList<string> Audiences,
    IReadOnlyList<string> ServiceScopes)
{
    public override string ToString() => nameof(NewClient);
}

public enum ClientRegistrationStatus
{
    Registered,
    InvalidClientId,
    InvalidDisplayName,
    InvalidRedirectUri,
    DuplicateClientId,
    InvalidAudience,
    InvalidServiceScope,
    InvalidCombination
}

public sealed record ClientRegistrationResult(ClientRegistrationStatus Status, string? Secret)
{
    public override string ToString() => Status.ToString();
}

public interface IClientStore
{
    Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken);

    Task<bool> IsResourceAsync(string clientId, CancellationToken cancellationToken);

    Task<bool> TryCreateAsync(NewClient client, CancellationToken cancellationToken);
}

public sealed partial class RegisterClient(IClientStore store, bool allowLoopbackHttp)
{
    public const int SecretBytes = 32;
    public const int MaximumDisplayNameLength = 100;
    public const int MaximumUris = 20;

    private static readonly HashSet<string> PersonalScopes = new(StringComparer.Ordinal)
    {
        "openid", "profile", "email", "offline_access", "address", "phone", "roles"
    };

    public async Task<ClientRegistrationResult> HandleAsync(
        ClientRegistrationRequest request,
        CancellationToken cancellationToken)
    {
        if (request.ClientId is null || !ClientIdPattern().IsMatch(request.ClientId))
        {
            return Refused(ClientRegistrationStatus.InvalidClientId);
        }

        var displayName = string.IsNullOrWhiteSpace(request.DisplayName) ? request.ClientId : request.DisplayName.Trim();

        if (displayName.Length > MaximumDisplayNameLength || displayName.Any(char.IsControl))
        {
            return Refused(ClientRegistrationStatus.InvalidDisplayName);
        }

        var audiences = (request.Audiences ?? []).Distinct(StringComparer.Ordinal).ToArray();
        var serviceScopes = (request.ServiceScopes ?? []).Distinct(StringComparer.Ordinal).ToArray();
        var service = serviceScopes.Length > 0;

        if ((request.ServiceScopes is not null && !service)
            || serviceScopes.Any(scope => !ServiceScopePattern().IsMatch(scope) || PersonalScopes.Contains(scope)))
        {
            return Refused(ClientRegistrationStatus.InvalidServiceScope);
        }

        if (((service || request.IsResource) && !request.Confidential)
            || (service && (request.RedirectUris.Count > 0
                || request.PostLogoutRedirectUris.Count > 0
                || request.AllowRefresh)))
        {
            return Refused(ClientRegistrationStatus.InvalidCombination);
        }

        if ((request.RedirectUris.Count == 0 && !service && !request.IsResource)
            || request.RedirectUris.Count > MaximumUris
            || request.PostLogoutRedirectUris.Count > MaximumUris
            || request.RedirectUris.Concat(request.PostLogoutRedirectUris)
                .Any(uri => !ClientUriRules.IsAcceptable(uri, allowLoopbackHttp)))
        {
            return Refused(ClientRegistrationStatus.InvalidRedirectUri);
        }

        if (await store.ExistsAsync(request.ClientId, cancellationToken))
        {
            return Refused(ClientRegistrationStatus.DuplicateClientId);
        }

        if (audiences.Length > MaximumUris || (service && audiences.Length == 0))
        {
            return Refused(ClientRegistrationStatus.InvalidAudience);
        }

        foreach (var audience in audiences)
        {
            if (!await store.IsResourceAsync(audience, cancellationToken))
            {
                return Refused(ClientRegistrationStatus.InvalidAudience);
            }
        }

        var secret = request.Confidential ? Convert.ToBase64String(RandomNumberGenerator.GetBytes(SecretBytes)) : null;
        var created = await store.TryCreateAsync(
            new NewClient(
                request.ClientId,
                displayName,
                secret,
                request.AllowRefresh,
                [.. request.RedirectUris.Distinct(StringComparer.Ordinal)],
                [.. request.PostLogoutRedirectUris.Distinct(StringComparer.Ordinal)],
                request.IsResource,
                audiences,
                serviceScopes),
            cancellationToken);

        return created
            ? new ClientRegistrationResult(ClientRegistrationStatus.Registered, secret)
            : Refused(ClientRegistrationStatus.DuplicateClientId);
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex ClientIdPattern();

    [GeneratedRegex(@"^[a-z][a-z0-9_.:-]{1,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex ServiceScopePattern();

    private static ClientRegistrationResult Refused(ClientRegistrationStatus status) => new(status, null);
}
