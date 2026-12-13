using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Api.Oidc;

internal static class OidcServer
{
    public const string AuthorizePath = "/connect/authorize";
    public const string TokenPath = "/connect/token";
    public const string UserInfoPath = "/connect/userinfo";
    public const string EndSessionPath = "/connect/endsession";

    public static readonly TimeSpan AccessTokenLifetime = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan IdentityTokenLifetime = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan AuthorizationCodeLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan RefreshTokenLifetime = TimeSpan.FromDays(7);

    public static IServiceCollection AddOidcServer(
        this IServiceCollection services,
        IConfiguration configuration,
        IHostEnvironment environment)
    {
        var settings = OidcSettings.Read(configuration, environment);

        services.AddOpenIddict().AddServer(server =>
        {
            server
                .SetIssuer(settings.Issuer)
                .SetAuthorizationEndpointUris(AuthorizePath)
                .SetTokenEndpointUris(TokenPath)
                .SetUserInfoEndpointUris(UserInfoPath)
                .SetEndSessionEndpointUris(EndSessionPath)
                .AllowAuthorizationCodeFlow()
                .AllowRefreshTokenFlow()
                .RequireProofKeyForCodeExchange()
                .RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.OfflineAccess)
                .SetAccessTokenLifetime(AccessTokenLifetime)
                .SetIdentityTokenLifetime(IdentityTokenLifetime)
                .SetAuthorizationCodeLifetime(AuthorizationCodeLifetime)
                .SetRefreshTokenLifetime(RefreshTokenLifetime)
                .SetRefreshTokenReuseLeeway(TimeSpan.Zero)
                .DisableSlidingRefreshTokenExpiration()
                .Configure(options =>
                {
                    options.CodeChallengeMethods.Clear();
                    options.CodeChallengeMethods.Add(CodeChallengeMethods.Sha256);
                })
                .AddEventHandler<OpenIddictServerEvents.ApplyTokenResponseContext>(handler =>
                    handler.UseSingletonHandler<TokenRefusalAudit>())
                .AddEventHandler<OpenIddictServerEvents.ValidateTokenContext>(handler =>
                    handler.UseScopedHandler<RefreshReuseAudit>()
                        .SetOrder(OpenIddictServerHandlers.Protection.ValidateTokenEntry.Descriptor.Order - 500)
                        .SetType(OpenIddictServerHandlerType.Custom));

            if (settings.Signing is not null)
            {
                server.AddSigningCertificate(settings.Signing);
            }
            else
            {
                server.AddDevelopmentSigningCertificate();
            }

            if (settings.Encryption is not null)
            {
                server.AddEncryptionCertificate(settings.Encryption);
            }
            else
            {
                server.AddDevelopmentEncryptionCertificate();
            }

            server.UseAspNetCore()
                .EnableAuthorizationEndpointPassthrough()
                .EnableTokenEndpointPassthrough()
                .EnableUserInfoEndpointPassthrough()
                .EnableEndSessionEndpointPassthrough();
        });

        return services;
    }
}
