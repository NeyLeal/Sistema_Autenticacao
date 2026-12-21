using System.Collections.Immutable;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Identity.Api.AccessControl;
using Identity.Api.Limits;
using Identity.Api.Sessions;
using Identity.Application.Oidc;
using Identity.Application.Sessions;
using Identity.Domain.Mfa;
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
    private const string AudiencesProperty = "audiences";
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
        routes.MapPost(OidcServer.RevocationPath, () => Results.BadRequest())
            .WithMetadata(new ServiceRequestLimit(ServiceRoute.Revocation))
            .AllowAnonymous();
        routes.MapPost(OidcServer.IntrospectionPath, () => Results.BadRequest())
            .WithMetadata(new ServiceRequestLimit(ServiceRoute.Introspection))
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
        var audiences = await AudiencesAsync(applications, application, http.RequestAborted);
        descriptor.Properties[AudiencesProperty] = JsonSerializer.SerializeToElement(audiences);
        descriptor.Properties[StampProperty] = JsonSerializer.SerializeToElement(Fingerprint(session.Account.SecurityStamp));
        descriptor.Properties[AuthenticatedAtProperty] =
            JsonSerializer.SerializeToElement(session.AuthenticatedAt.ToUnixTimeSeconds());
        descriptor.Properties[OidcSecondFactor.MethodsProperty] =
            JsonSerializer.SerializeToElement((int)session.Methods);

        var authorization = await authorizations.CreateAsync(descriptor, http.RequestAborted);
        var authorizationId = await authorizations.GetIdAsync(authorization, http.RequestAborted);
        var principal = BuildPrincipal(
            session.Account, session.AuthenticatedAt, session.Methods, scopes, authorizationId!, audiences);

        return Results.SignIn(principal, properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> ExchangeAsync(
        HttpContext http,
        IOidcAccounts accounts,
        IOpenIddictAuthorizationManager authorizations,
        IOpenIddictTokenManager tokens,
        IOpenIddictApplicationManager applications,
        ILoggerFactory loggers,
        TimeProvider clock)
    {
        var request = http.GetOpenIddictServerRequest();

        if (request is not null && request.IsClientCredentialsGrantType())
        {
            return await IssueServiceTokenAsync(
                request,
                applications,
                loggers.CreateLogger("Identity.Api.Oidc.Exchange"),
                http.RequestAborted);
        }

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
        var methods = OidcSecondFactor.Methods(properties);

        if (account is null
            || !await accounts.SatisfiesSecondFactorAsync(personId, methods, http.RequestAborted)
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

        var audiences = properties.TryGetValue(AudiencesProperty, out var stored) ? Strings(stored) : [];
        var scopes = await CurrentScopesAsync(
            applications, request.ClientId, presented.GetScopes(), http.RequestAborted);
        var principal = BuildPrincipal(account, authenticatedAt, methods, scopes, authorizationId, audiences);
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
        IOpenIddictAuthorizationManager authorizations,
        IOpenIddictApplicationManager applications,
        AccessClaims access,
        ILoggerFactory loggers,
        TimeProvider clock)
    {
        var authentication = await http.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var principal = authentication.Principal;

        if (principal is null
            || !await IsPersonAsync(principal, authorizations, http.RequestAborted)
            || !Guid.TryParse(principal.GetClaim(Claims.Subject), out var personId))
        {
            return Refuse(Errors.InvalidToken, "O token de acesso não é válido.", challenge: true);
        }

        var account = await accounts.FindEligibleAsync(personId, clock.GetUtcNow(), http.RequestAborted);

        if (account is null
            || !await OidcSecondFactor.IsSatisfiedAsync(
                principal.GetAuthorizationId(), personId, authorizations, accounts, http.RequestAborted))
        {
            return Refuse(Errors.InvalidToken, "O token de acesso não é válido.", challenge: true);
        }

        var claims = new Dictionary<string, object> { [Claims.Subject] = account.PersonId.ToString() };

        if (principal.HasScope(Scopes.Email))
        {
            claims[Claims.Email] = account.Email;
            claims[Claims.EmailVerified] = account.EmailVerified;
        }

        try
        {
            if (await SingleResourceAsync(principal, applications, http.RequestAborted) is { } resource
                && await access.ForResourceAsync(principal, resource, http.RequestAborted) is { } grants)
            {
                if (grants.Roles.Count > 0)
                {
                    claims[AccessClaims.Roles] = grants.Roles;
                }

                if (grants.Permissions.Count > 0)
                {
                    claims[AccessClaims.Permissions] = grants.Permissions;
                }
            }
        }
        catch (Exception exception) when (!http.RequestAborted.IsCancellationRequested)
        {
            OidcAudit.GrantsUnavailable(loggers.CreateLogger("Identity.Api.Oidc.UserInfo"), exception.GetType().Name);
            return Results.Json(
                new { error = Errors.TemporarilyUnavailable },
                statusCode: StatusCodes.Status503ServiceUnavailable);
        }

        return Results.Json(claims);
    }

    private static async Task<string?> SingleResourceAsync(
        ClaimsPrincipal principal,
        IOpenIddictApplicationManager applications,
        CancellationToken cancellationToken)
    {
        if (principal.GetAudiences() is not [var audience]
            || principal.GetPresenters() is not [var presenter]
            || await applications.FindByClientIdAsync(presenter, cancellationToken) is not { } client)
        {
            return null;
        }

        var registered = await AudiencesAsync(applications, client, cancellationToken);

        return registered.Contains(audience, StringComparer.Ordinal) ? audience : null;
    }

    private static async Task<string[]> CurrentScopesAsync(
        IOpenIddictApplicationManager applications,
        string? clientId,
        IEnumerable<string> granted,
        CancellationToken cancellationToken)
    {
        var application = string.IsNullOrEmpty(clientId)
            ? null
            : await applications.FindByClientIdAsync(clientId, cancellationToken);
        var permissions = application is null
            ? []
            : await applications.GetPermissionsAsync(application, cancellationToken);

        return
        [
            .. granted.Where(scope => scope is Scopes.OpenId or Scopes.OfflineAccess
                || permissions.Contains(Permissions.Prefixes.Scope + scope))
        ];
    }

    private static async Task<bool> IsPersonAsync(
        ClaimsPrincipal principal,
        IOpenIddictAuthorizationManager authorizations,
        CancellationToken cancellationToken)
    {
        if (principal.GetClaim(OidcClaims.SubjectKind) is { } kind)
        {
            return kind == OidcClaims.Person;
        }

        var authorizationId = principal.GetAuthorizationId();
        var authorization = authorizationId is null
            ? null
            : await authorizations.FindByIdAsync(authorizationId, cancellationToken);

        if (authorization is null)
        {
            return false;
        }

        var properties = await authorizations.GetPropertiesAsync(authorization, cancellationToken);

        return properties.ContainsKey(StampProperty)
            && properties.ContainsKey(AuthenticatedAtProperty)
            && await authorizations.GetSubjectAsync(authorization, cancellationToken)
                == principal.GetClaim(Claims.Subject);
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
        AuthenticationMethods methods,
        IEnumerable<string> scopes,
        string authorizationId,
        string[] audiences)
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
        identity.AddClaim(new Claim(
            Claims.AuthenticationMethodReference,
            JsonSerializer.Serialize(SecondFactorPolicy.References(methods)),
            "JSON_ARRAY"));

        if (granted.Contains(Scopes.Email))
        {
            identity.AddClaim(new Claim(Claims.Email, account.Email));
            identity.AddClaim(new Claim(Claims.EmailVerified, account.EmailVerified ? "true" : "false", ClaimValueTypes.Boolean));
        }

        identity.AddClaim(new Claim(OidcClaims.SubjectKind, OidcClaims.Person));

        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes(granted);
        principal.SetResources(audiences);
        principal.SetAuthorizationId(authorizationId);
        principal.SetDestinations(claim => claim.Type == OidcClaims.SubjectKind
            ? [Destinations.AccessToken]
            : claim.Type == Claims.Subject
            ? [Destinations.AccessToken, Destinations.IdentityToken]
            : [Destinations.IdentityToken]);

        return principal;
    }

    private static async Task<IResult> IssueServiceTokenAsync(
        OpenIddictRequest request,
        IOpenIddictApplicationManager applications,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        var application = string.IsNullOrEmpty(request.ClientId)
            ? null
            : await applications.FindByClientIdAsync(request.ClientId, cancellationToken);

        if (application is null
            || !await applications.HasClientTypeAsync(application, ClientTypes.Confidential, cancellationToken)
            || !await applications.HasPermissionAsync(application, Permissions.GrantTypes.ClientCredentials, cancellationToken))
        {
            return Refuse(Errors.UnauthorizedClient, "O cliente não pode usar esta concessão.");
        }

        var scopes = request.GetScopes();
        var audiences = await AudiencesAsync(applications, application, cancellationToken);
        var permissions = await applications.GetPermissionsAsync(application, cancellationToken);

        if (scopes.Length == 0
            || audiences.Length == 0
            || scopes.Any(scope => scope is Scopes.OpenId or Scopes.Profile or Scopes.Email or Scopes.OfflineAccess or Scopes.Roles
                || !permissions.Contains(Permissions.Prefixes.Scope + scope)))
        {
            return Refuse(Errors.InvalidScope, "Escopo de serviço não permitido.");
        }

        var identity = new ClaimsIdentity(
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            Claims.Name,
            Claims.Role);
        identity.AddClaim(new Claim(Claims.Subject, request.ClientId!));
        identity.AddClaim(new Claim(OidcClaims.SubjectKind, OidcClaims.Service));

        var principal = new ClaimsPrincipal(identity);
        principal.SetScopes(scopes);
        principal.SetResources(audiences);
        principal.SetDestinations(_ => [Destinations.AccessToken]);
        OidcAudit.TokensIssued(logger, request.ClientId!, "servico", request.GrantType ?? string.Empty);

        return Results.SignIn(principal, properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<string[]> AudiencesAsync(
        IOpenIddictApplicationManager applications,
        object application,
        CancellationToken cancellationToken)
    {
        var properties = await applications.GetPropertiesAsync(application, cancellationToken);

        return properties.TryGetValue(ClientProperties.Audiences, out var value) ? Strings(value) : [];
    }

    private static string[] Strings(JsonElement value) =>
        value.ValueKind == JsonValueKind.Array
            ? [.. value.EnumerateArray().Select(item => item.GetString()!)]
            : [];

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
