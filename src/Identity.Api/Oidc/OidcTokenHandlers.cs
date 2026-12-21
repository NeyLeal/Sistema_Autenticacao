using System.Collections.Immutable;
using Identity.Api.AccessControl;
using Identity.Application.AccessControl;
using Identity.Application.Oidc;
using Microsoft.AspNetCore;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.Api.Oidc;

internal static class OidcTokenHandlers
{
    public static void AddTokenManagement(this OpenIddictServerBuilder server)
    {
        server.RemoveEventHandler(OpenIddictServerHandlers.Revocation.ValidateAuthorizedParty.Descriptor);
        server.RemoveEventHandler(OpenIddictServerHandlers.Revocation.RevokeToken.Descriptor);
        server.AddEventHandler<HandleRevocationRequestContext>(handler =>
            handler.UseScopedHandler<OwnedTokenRevocation>()
                .SetOrder(OpenIddictServerHandlers.Revocation.AttachPrincipal.Descriptor.Order + 500));
        server.AddEventHandler<ValidateIntrospectionRequestContext>(handler =>
            handler.UseSingletonHandler<IntrospectionAudience>()
                .SetOrder(OpenIddictServerHandlers.Introspection.ValidateAuthorizedParty.Descriptor.Order + 500));
        server.AddEventHandler<HandleIntrospectionRequestContext>(handler =>
            handler.UseScopedHandler<IntrospectionSecondFactor>()
                .SetOrder(int.MaxValue - 100_500));
        server.AddEventHandler<HandleIntrospectionRequestContext>(handler =>
            handler.UseSingletonHandler<MinimalIntrospection>()
                .SetOrder(int.MaxValue - 100_000));
        server.AddEventHandler<HandleIntrospectionRequestContext>(handler =>
            handler.UseScopedHandler<IntrospectionAccess>()
                .SetOrder(int.MaxValue - 99_000));
        server.AddEventHandler<ApplyRevocationResponseContext>(handler =>
            handler.UseSingletonHandler<RevocationAudit>()
                .SetOrder(int.MinValue + 100_000));
        server.AddEventHandler<ApplyIntrospectionResponseContext>(handler =>
            handler.UseSingletonHandler<IntrospectionResult>()
                .SetOrder(int.MinValue + 100_000));
        server.AddEventHandler<ApplyIntrospectionResponseContext>(handler =>
            handler.UseSingletonHandler<IntrospectionUnavailableStatus>()
                .SetOrder(OpenIddictServerAspNetCoreHandlers
                    .AttachHttpResponseCode<ApplyIntrospectionResponseContext>.Descriptor.Order + 500));
    }
}

internal sealed class OwnedTokenRevocation(
    IOidcRevocation revocation,
    IOpenIddictTokenManager tokens,
    ILogger<OwnedTokenRevocation> logger)
    : IOpenIddictServerHandler<HandleRevocationRequestContext>
{
    public async ValueTask HandleAsync(HandleRevocationRequestContext context)
    {
        var principal = context.GenericTokenPrincipal;
        var clientId = context.Request.ClientId;

        if (principal is null || string.IsNullOrEmpty(clientId) || !principal.HasPresenter(clientId))
        {
            return;
        }

        var authorizationId = principal.GetAuthorizationId();

        try
        {
            if (principal.HasTokenType(TokenTypeIdentifiers.RefreshToken)
                && Guid.TryParse(authorizationId, out var chain))
            {
                await revocation.RevokeAuthorizationAsync(chain, context.CancellationToken);
            }
            else
            {
                var tokenId = principal.GetTokenId();
                var token = tokenId is null ? null : await tokens.FindByIdAsync(tokenId, context.CancellationToken);

                if (token is not null && !await tokens.TryRevokeAsync(token, context.CancellationToken))
                {
                    Unavailable(context, clientId, "token_nao_revogado");
                    return;
                }
            }
        }
        catch (Exception exception) when (!context.CancellationToken.IsCancellationRequested)
        {
            Unavailable(context, clientId, exception.GetType().Name);
            return;
        }

        OidcAudit.TokenRevoked(
            logger,
            TokenRefusalAudit.Clean(clientId),
            TokenRefusalAudit.Clean(authorizationId ?? principal.GetTokenId()));
    }

    private void Unavailable(HandleRevocationRequestContext context, string clientId, string reason)
    {
        OidcAudit.RevocationFailed(logger, TokenRefusalAudit.Clean(clientId), reason);
        context.Reject(Errors.TemporarilyUnavailable, "Tente novamente.");
    }
}

internal sealed class IntrospectionAudience : IOpenIddictServerHandler<ValidateIntrospectionRequestContext>
{
    public ValueTask HandleAsync(ValidateIntrospectionRequestContext context)
    {
        var principal = context.GenericTokenPrincipal;
        var clientId = context.Request.ClientId;

        if (principal is null
            || string.IsNullOrEmpty(clientId)
            || !principal.HasTokenType(TokenTypeIdentifiers.AccessToken)
            || !principal.HasAudience(clientId))
        {
            context.Reject(Errors.InvalidToken, "O token não está ativo.");
        }

        return default;
    }
}

internal sealed class MinimalIntrospection : IOpenIddictServerHandler<HandleIntrospectionRequestContext>
{
    public ValueTask HandleAsync(HandleIntrospectionRequestContext context)
    {
        var principal = context.GenericTokenPrincipal!;
        var caller = context.Request.ClientId!;

        context.ClientId = principal.GetPresenters().FirstOrDefault();
        context.Subject = principal.GetClaim(Claims.Subject);
        context.Username = null;
        context.TokenId = null;
        context.TokenUsage = null;
        context.TokenType = TokenTypes.Bearer;
        context.NotBefore = null;
        context.Audiences.Clear();
        context.Audiences.Add(caller);
        context.Claims.Clear();
        context.Claims[Claims.Scope] = string.Join(' ', principal.GetScopes());

        return default;
    }
}

internal sealed class IntrospectionAccess(AccessClaims access, ILogger<IntrospectionAccess> logger)
    : IOpenIddictServerHandler<HandleIntrospectionRequestContext>
{
    public async ValueTask HandleAsync(HandleIntrospectionRequestContext context)
    {
        AccessGrants? grants;

        try
        {
            grants = await access.ForResourceAsync(
                context.GenericTokenPrincipal!,
                context.Request.ClientId!,
                context.CancellationToken);
        }
        catch (Exception exception) when (!context.CancellationToken.IsCancellationRequested)
        {
            OidcAudit.GrantsUnavailable(logger, exception.GetType().Name);
            context.Reject(Errors.TemporarilyUnavailable, "Tente novamente.");
            return;
        }

        if (grants is { Roles.Count: > 0 })
        {
            context.Claims[AccessClaims.Roles] = new OpenIddictParameter(grants.Roles.ToImmutableArray<string?>());
        }

        if (grants is { Permissions.Count: > 0 })
        {
            context.Claims[AccessClaims.Permissions] =
                new OpenIddictParameter(grants.Permissions.ToImmutableArray<string?>());
        }
    }
}

internal sealed class RevocationAudit(ILogger<RevocationAudit> logger)
    : IOpenIddictServerHandler<ApplyRevocationResponseContext>
{
    public ValueTask HandleAsync(ApplyRevocationResponseContext context)
    {
        if (context.Response.Error is Errors.InvalidToken or Errors.UnsupportedTokenType)
        {
            context.Response.Error = null;
            context.Response.ErrorDescription = null;
            context.Response.ErrorUri = null;
        }

        var clientId = TokenRefusalAudit.Clean(context.Request?.ClientId);
        var result = string.IsNullOrEmpty(context.Response.Error)
            ? "atendida"
            : TokenRefusalAudit.Clean(context.Response.Error);
        OidcAudit.RevocationAnswered(logger, clientId, result);

        if (string.IsNullOrEmpty(context.Response.Error) && context.Transaction.GetHttpRequest() is { } request)
        {
            request.HttpContext.Response.StatusCode = StatusCodes.Status200OK;
            context.HandleRequest();
        }

        return default;
    }
}

internal sealed class IntrospectionResult(ILogger<IntrospectionResult> logger)
    : IOpenIddictServerHandler<ApplyIntrospectionResponseContext>
{
    public ValueTask HandleAsync(ApplyIntrospectionResponseContext context)
    {
        if (context.Response.Error is Errors.InvalidToken or Errors.UnsupportedTokenType)
        {
            context.Response.Error = null;
            context.Response.ErrorDescription = null;
            context.Response.ErrorUri = null;
            context.Response[Claims.Active] = false;
        }

        var error = context.Response.Error;
        var active = (bool?)context.Response[Claims.Active];

        var clientId = TokenRefusalAudit.Clean(context.Request?.ClientId);
        var result = !string.IsNullOrEmpty(error) ? TokenRefusalAudit.Clean(error) : active is true ? "ativo" : "inativo";
        OidcAudit.IntrospectionAnswered(logger, clientId, result);

        return default;
    }
}

internal sealed class IntrospectionUnavailableStatus : IOpenIddictServerHandler<ApplyIntrospectionResponseContext>
{
    public ValueTask HandleAsync(ApplyIntrospectionResponseContext context)
    {
        if (context.Response.Error is Errors.TemporarilyUnavailable && context.Transaction.GetHttpRequest() is { } request)
        {
            request.HttpContext.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        }

        return default;
    }
}
