using System.Collections.Immutable;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Identity.Api.Limits;
using Identity.Api.Sessions;
using Identity.Application.Oidc;
using Identity.Application.Sessions;
using Identity.Domain.Oidc;
using Identity.Domain.Security;
using Identity.Infrastructure.Registrations;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Api.Oidc;

internal static class OidcEndpoints
{
    private const string StampProperty = "stamp";
    private const string AuthenticatedAtProperty = "auth_time";
    private const string LoginPath = "/entrar";
    private const string ReturnParameter = "retorno";

    private static readonly string[] ServerScheme = [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme];

    public static void MapOidcEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapMethods(OidcServer.AuthorizePath, [HttpMethods.Get, HttpMethods.Post], AuthorizeAsync)
            .WithMetadata(new AnonymousRequestLimit())
            .AllowAnonymous();
        routes.MapPost(OidcServer.TokenPath, ExchangeAsync)
            .WithMetadata(new AnonymousRequestLimit())
            .AllowAnonymous();
        routes.MapMethods(OidcServer.UserInfoPath, [HttpMethods.Get, HttpMethods.Post], UserInfoAsync)
            .WithMetadata(new NoStoreResponse())
            .RequireAuthorization(new AuthorizeAttribute
            {
                AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme
            });
        routes.MapMethods(OidcServer.EndSessionPath, [HttpMethods.Get, HttpMethods.Post], EndSessionAsync)
            .WithMetadata(new AnonymousRequestLimit())
            .AllowAnonymous();
    }

    private static async Task<IResult> AuthorizeAsync(
        HttpContext http,
        IOidcAccounts accounts,
        IOpenIddictApplicationManager applications,
        IOpenIddictAuthorizationManager authorizations,
        IOptions<RegistrationOptions> registration,
        TimeProvider clock)
    {
        var request = http.GetOpenIddictServerRequest();

        if (request is null || string.IsNullOrEmpty(request.ClientId))
        {
            return Results.BadRequest();
        }

        var now = clock.GetUtcNow();
        var tokenHash = await SessionHashAsync(http);
        var session = tokenHash is null
            ? null
            : await accounts.FindBySessionAsync(tokenHash, now, http.RequestAborted);

        if (session is null)
        {
            if (tokenHash is not null
                && await accounts.FindSessionPersonAsync(tokenHash, now, http.RequestAborted) is not null)
            {
                return Refuse(Errors.AccessDenied, "A conta não pode autorizar o acesso.");
            }

            return request.HasPromptValue(PromptValues.None)
                ? Refuse(Errors.LoginRequired, "É necessário entrar para continuar.")
                : RedirectToLogin(http, registration.Value.PublicOrigin);
        }

        var application = await applications.FindByClientIdAsync(request.ClientId, http.RequestAborted);

        if (application is null)
        {
            return Refuse(Errors.InvalidClient, "Cliente não reconhecido.");
        }

        var scopes = request.GetScopes();
        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            ApplicationId = await applications.GetIdAsync(application, http.RequestAborted),
            Subject = session.Account.PersonId.ToString(),
            Type = AuthorizationTypes.AdHoc,
            Status = Statuses.Valid,
            CreationDate = now
        };
        descriptor.Scopes.UnionWith(scopes);
        descriptor.Properties[StampProperty] = JsonSerializer.SerializeToElement(Fingerprint(session.Account.SecurityStamp));
        descriptor.Properties[AuthenticatedAtProperty] =
            JsonSerializer.SerializeToElement(session.AuthenticatedAt.ToUnixTimeSeconds());

        var authorization = await authorizations.CreateAsync(descriptor, http.RequestAborted);
        var authorizationId = await authorizations.GetIdAsync(authorization, http.RequestAborted);
        var principal = BuildPrincipal(session.Account, session.AuthenticatedAt, scopes, authorizationId!);

        return Results.SignIn(principal, properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> ExchangeAsync(
        HttpContext http,
        IOidcAccounts accounts,
        IOpenIddictAuthorizationManager authorizations,
        IOpenIddictTokenManager tokens,
        ILoggerFactory loggers,
        TimeProvider clock)
    {
        var request = http.GetOpenIddictServerRequest();

        if (request is null || !(request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType()))
        {
            return Refuse(Errors.UnsupportedGrantType, "Concessão não suportada.");
        }

        var logger = loggers.CreateLogger("Identity.Api.Oidc.Exchange");
        var authentication = await http.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var presented = authentication.Principal;
        var authorizationId = presented?.GetAuthorizationId();
        var now = clock.GetUtcNow();

        if (presented is null
            || authorizationId is null
            || !Guid.TryParse(presented.GetClaim(Claims.Subject), out var personId))
        {
            return Refuse(Errors.InvalidGrant, "O token não é mais válido.");
        }

        var authorization = await authorizations.FindByIdAsync(authorizationId, http.RequestAborted);
        var properties = authorization is null
            ? ImmutableDictionary<string, JsonElement>.Empty
            : await authorizations.GetPropertiesAsync(authorization, http.RequestAborted);
        var valid = authorization is not null
            && await authorizations.HasStatusAsync(authorization, Statuses.Valid, http.RequestAborted)
            && properties.TryGetValue(StampProperty, out _)
            && properties.TryGetValue(AuthenticatedAtProperty, out var authenticatedAtValue)
            && authenticatedAtValue.ValueKind == JsonValueKind.Number;
        var account = valid
            ? await accounts.FindEligibleAsync(personId, now, http.RequestAborted)
            : null;
        var authenticatedAt = valid
            ? DateTimeOffset.FromUnixTimeSeconds(properties[AuthenticatedAtProperty].GetInt64())
            : default;
        var expiresAt = authenticatedAt + OidcServer.RefreshTokenLifetime;

        if (account is null
            || !StampMatches(properties[StampProperty], account.SecurityStamp)
            || (request.IsRefreshTokenGrantType() && now >= expiresAt))
        {
            if (authorization is not null)
            {
                await authorizations.TryRevokeAsync(authorization, http.RequestAborted);
                await tokens.RevokeByAuthorizationIdAsync(authorizationId, http.RequestAborted);
                OidcAudit.AuthorizationRevoked(logger, authorizationId);
            }

            return Refuse(Errors.InvalidGrant, "O token não é mais válido.");
        }

        var principal = BuildPrincipal(account, authenticatedAt, presented.GetScopes(), authorizationId);
        var remaining = expiresAt - now;

        if (remaining > TimeSpan.Zero)
        {
            principal.SetRefreshTokenLifetime(remaining);
        }

        OidcAudit.TokensIssued(logger, request.ClientId ?? string.Empty, authorizationId, request.GrantType ?? string.Empty);

        return Results.SignIn(principal, properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> UserInfoAsync(
        HttpContext http,
        IOidcAccounts accounts,
        TimeProvider clock)
    {
        var authentication = await http.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var principal = authentication.Principal;

        if (principal is null || !Guid.TryParse(principal.GetClaim(Claims.Subject), out var personId))
        {
            return Refuse(Errors.InvalidToken, "O token de acesso não é válido.", challenge: true);
        }

        var account = await accounts.FindEligibleAsync(personId, clock.GetUtcNow(), http.RequestAborted);

        if (account is null)
        {
            return Refuse(Errors.InvalidToken, "O token de acesso não é válido.", challenge: true);
        }

        var claims = new Dictionary<string, object> { [Claims.Subject] = account.PersonId.ToString() };

        if (principal.HasScope(Scopes.Email))
        {
            claims[Claims.Email] = account.Email;
            claims[Claims.EmailVerified] = account.EmailVerified;
        }

        return Results.Json(claims);
    }

    private static async Task<IResult> EndSessionAsync(
        HttpContext http,
        IOidcAccounts accounts,
        ISessionStore sessions,
        IOpenIddictApplicationManager applications,
        IOpenIddictAuthorizationManager authorizations,
        IOpenIddictTokenManager tokens,
        ILoggerFactory loggers,
        TimeProvider clock)
    {
        var request = http.GetOpenIddictServerRequest();

        if (request is null || string.IsNullOrEmpty(request.IdTokenHint))
        {
            return Results.Json(new { error = Errors.InvalidRequest }, statusCode: StatusCodes.Status400BadRequest);
        }

        var hint = (await http.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
        var tokenHash = await SessionHashAsync(http);

        if (hint is null
            || tokenHash is null
            || !Guid.TryParse(hint.GetClaim(Claims.Subject), out var hintPerson)
            || await accounts.FindSessionPersonAsync(tokenHash, clock.GetUtcNow(), http.RequestAborted) != hintPerson)
        {
            return Results.Json(new { error = Errors.InvalidRequest }, statusCode: StatusCodes.Status400BadRequest);
        }

        await sessions.EndAsync(tokenHash, http.RequestAborted);
        await http.SignOutAsync(SessionAuthentication.Scheme);

        var clientId = hint.GetPresenters().FirstOrDefault();
        var application = clientId is null
            ? null
            : await applications.FindByClientIdAsync(clientId, http.RequestAborted);

        if (application is not null)
        {
            var applicationId = await applications.GetIdAsync(application, http.RequestAborted);

            var granted = new List<object>();

            await foreach (var authorization in authorizations.FindAsync(
                hintPerson.ToString(),
                applicationId,
                Statuses.Valid,
                AuthorizationTypes.AdHoc,
                scopes: null,
                http.RequestAborted))
            {
                granted.Add(authorization);
            }

            foreach (var authorization in granted)
            {
                var id = await authorizations.GetIdAsync(authorization, http.RequestAborted);
                await authorizations.TryRevokeAsync(authorization, http.RequestAborted);
                await tokens.RevokeByAuthorizationIdAsync(id!, http.RequestAborted);
                OidcAudit.AuthorizationRevoked(loggers.CreateLogger("Identity.Api.Oidc.EndSession"), id!);
            }
        }

        return Results.SignOut(properties: null, ServerScheme);
    }

    private static ClaimsPrincipal BuildPrincipal(
        OidcAccount account,
        DateTimeOffset authenticatedAt,
        IEnumerable<string> scopes,
        string authorizationId)
    {
        var identity = new ClaimsIdentity(
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            Claims.Name,
            Claims.Role);
        var granted = scopes.ToList();

        identity.AddClaim(new Claim(Claims.Subject, account.PersonId.ToString()));
        identity.AddClaim(new Claim(
            Claims.AuthenticationTime,
            authenticatedAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            ClaimValueTypes.Integer64));

        if (granted.Contains(Scopes.Email))
        {
            identity.AddClaim(new Claim(Claims.Email, account.Email));
            identity.AddClaim(new Claim(Claims.EmailVerified, account.EmailVerified ? "true" : "false", ClaimValueTypes.Boolean));
        }

        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes(granted);
        principal.SetAuthorizationId(authorizationId);
        principal.SetDestinations(claim => claim.Type == Claims.Subject
            ? [Destinations.AccessToken, Destinations.IdentityToken]
            : [Destinations.IdentityToken]);

        return principal;
    }

    private static async Task<byte[]?> SessionHashAsync(HttpContext http)
    {
        var result = await http.AuthenticateAsync(SessionAuthentication.Scheme);

        return result.Succeeded
            && result.Principal is not null
            && OpaqueToken.TryHash(SessionAuthentication.SessionToken(result.Principal), out var hash)
                ? hash
                : null;
    }

    private static IResult RedirectToLogin(HttpContext http, string? publicOrigin)
    {
        var pairs = (HttpMethods.IsPost(http.Request.Method)
                ? http.Request.Form.AsEnumerable()
                : http.Request.Query.AsEnumerable())
            .SelectMany(pair => pair.Value.Select(value =>
                $"{Uri.EscapeDataString(pair.Key)}={Uri.EscapeDataString(value ?? string.Empty)}"));
        var returnPath = AuthorizationReturnPath.Prefix + string.Join('&', pairs);

        if (!AuthorizationReturnPath.IsValid(returnPath) || !Uri.TryCreate(publicOrigin, UriKind.Absolute, out var origin))
        {
            return Results.Json(new { error = Errors.ServerError }, statusCode: StatusCodes.Status400BadRequest);
        }

        var location = $"{origin.GetLeftPart(UriPartial.Authority)}{LoginPath}?{ReturnParameter}={Uri.EscapeDataString(returnPath)}";

        return Results.Redirect(location);
    }

    private static IResult Refuse(string error, string description, bool challenge = false)
    {
        var properties = new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
        });

        return challenge
            ? Results.Challenge(properties, ServerScheme)
            : Results.Forbid(properties, ServerScheme);
    }

    private static string Fingerprint(string securityStamp) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(securityStamp)));

    private static bool StampMatches(JsonElement stored, string securityStamp)
    {
        var expected = Encoding.ASCII.GetBytes(Fingerprint(securityStamp));
        var actual = Encoding.ASCII.GetBytes(stored.ValueKind == JsonValueKind.String ? stored.GetString()! : string.Empty);

        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
}
