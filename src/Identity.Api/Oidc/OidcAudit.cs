using OpenIddict.Abstractions;
using OpenIddict.Server;

namespace Identity.Api.Oidc;

internal static partial class OidcAudit
{
    [LoggerMessage(Level = LogLevel.Information, Message = "Tokens OIDC emitidos: cliente {ClientId}, autorização {AuthorizationId}, concessão {Grant}")]
    public static partial void TokensIssued(ILogger logger, string clientId, string authorizationId, string grant);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Troca OIDC recusada: cliente {ClientId}, concessão {Grant}, erro {Error}")]
    public static partial void ExchangeRefused(ILogger logger, string clientId, string grant, string error);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Autorização OIDC revogada: {AuthorizationId}")]
    public static partial void AuthorizationRevoked(ILogger logger, string authorizationId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Reuso de refresh OIDC detectado: cliente {ClientId}, autorização {AuthorizationId}")]
    public static partial void RefreshReuseDetected(ILogger logger, string clientId, string authorizationId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Cliente OIDC registrado: cliente {ClientId}, tipo {ClientType}")]
    public static partial void ClientRegistered(ILogger logger, string clientId, string clientType);
}

internal sealed class RefreshReuseAudit(
    IOpenIddictTokenManager tokens,
    ILogger<RefreshReuseAudit> logger)
    : IOpenIddictServerHandler<OpenIddictServerEvents.ValidateTokenContext>
{
    public async ValueTask HandleAsync(OpenIddictServerEvents.ValidateTokenContext context)
    {
        if (context.IsRejected
            || context.TokenId is not { Length: > 0 } tokenId
            || context.ValidTokenTypes.Count != 1
            || !context.ValidTokenTypes.Contains(OpenIddictConstants.TokenTypeIdentifiers.RefreshToken))
        {
            return;
        }

        var token = await tokens.FindByIdAsync(tokenId);

        if (token is null || !await tokens.HasStatusAsync(token, OpenIddictConstants.Statuses.Redeemed))
        {
            return;
        }

        var authorizationId = await tokens.GetAuthorizationIdAsync(token);

        OidcAudit.RefreshReuseDetected(
            logger,
            TokenRefusalAudit.Clean(context.Request?.ClientId),
            TokenRefusalAudit.Clean(authorizationId));
    }
}

internal sealed class TokenRefusalAudit(ILogger<TokenRefusalAudit> logger)
    : IOpenIddictServerHandler<OpenIddictServerEvents.ApplyTokenResponseContext>
{
    public ValueTask HandleAsync(OpenIddictServerEvents.ApplyTokenResponseContext context)
    {
        if (!string.IsNullOrEmpty(context.Error))
        {
            OidcAudit.ExchangeRefused(
                logger,
                Clean(context.Request?.ClientId),
                Clean(context.Request?.GrantType),
                Clean(context.Error));
        }

        return default;
    }

    public static string Clean(string? value) =>
        value is { Length: > 0 and <= 100 } && value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-')
            ? value
            : "desconhecido";
}
