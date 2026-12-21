using System.Text.Json;
using Identity.Application.Oidc;
using Identity.Domain.Mfa;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Api.Oidc;

internal static class OidcSecondFactor
{
    public const string MethodsProperty = "amr";

    public static AuthenticationMethods Methods(IReadOnlyDictionary<string, JsonElement> properties) =>
        properties.TryGetValue(MethodsProperty, out var value) && value.ValueKind == JsonValueKind.Number
            ? (AuthenticationMethods)value.GetInt32()
            : AuthenticationMethods.PasswordProof;

    public static async Task<bool> IsSatisfiedAsync(
        string? authorizationId,
        Guid personId,
        IOpenIddictAuthorizationManager authorizations,
        IOidcAccounts accounts,
        CancellationToken cancellationToken)
    {
        if (authorizationId is null
            || await authorizations.FindByIdAsync(authorizationId, cancellationToken) is not { } authorization)
        {
            return false;
        }

        var properties = await authorizations.GetPropertiesAsync(authorization, cancellationToken);

        return await accounts.SatisfiesSecondFactorAsync(personId, Methods(properties), cancellationToken);
    }
}

internal sealed class IntrospectionSecondFactor(
    IOpenIddictAuthorizationManager authorizations,
    IOidcAccounts accounts,
    ILogger<IntrospectionSecondFactor> logger)
    : IOpenIddictServerHandler<HandleIntrospectionRequestContext>
{
    public async ValueTask HandleAsync(HandleIntrospectionRequestContext context)
    {
        var principal = context.GenericTokenPrincipal!;

        if (principal.GetClaim(OidcClaims.SubjectKind) == OidcClaims.Service
            || !Guid.TryParse(principal.GetClaim(Claims.Subject), out var personId))
        {
            return;
        }

        try
        {
            if (!await OidcSecondFactor.IsSatisfiedAsync(
                principal.GetAuthorizationId(), personId, authorizations, accounts, context.CancellationToken))
            {
                context.Reject(Errors.InvalidToken, "O token não está ativo.");
            }
        }
        catch (Exception exception) when (!context.CancellationToken.IsCancellationRequested)
        {
            OidcAudit.GrantsUnavailable(logger, exception.GetType().Name);
            context.Reject(Errors.TemporarilyUnavailable, "Tente novamente.");
        }
    }
}
