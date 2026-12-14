using System.Security.Claims;
using Identity.Api.Oidc;
using Identity.Application.AccessControl;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Api.AccessControl;

internal sealed class AccessClaims(
    IOpenIddictApplicationManager applications,
    IAccessStore store,
    TimeProvider clock)
{
    public const string Roles = "roles";
    public const string Permissions = "permissions";

    public async Task<AccessGrants?> ForResourceAsync(
        ClaimsPrincipal principal,
        string resource,
        CancellationToken cancellationToken)
    {
        if (!principal.HasScope(Scopes.Roles)
            || principal.GetClaim(OidcClaims.SubjectKind) != OidcClaims.Person
            || !Guid.TryParse(principal.GetClaim(Claims.Subject), out var personId)
            || principal.GetPresenters() is not [var presenter]
            || await applications.FindByClientIdAsync(presenter, cancellationToken) is not { } client
            || !await applications.HasPermissionAsync(
                client, OpenIddictConstants.Permissions.Scopes.Roles, cancellationToken)
            || await store.FindResourceAsync(resource, cancellationToken) is not { } applicationId)
        {
            return null;
        }

        return await store.FindGrantsAsync(applicationId, personId, clock.GetUtcNow(), cancellationToken);
    }
}
