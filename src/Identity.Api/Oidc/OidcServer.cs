using Microsoft.Extensions.Options;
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

    public const string RevocationPath = "/connect/revoke";
    public const string IntrospectionPath = "/connect/introspect";
    public const string DiscoveryPath = "/.well-known/openid-configuration";
    public const string AuthorizationServerMetadataPath = "/.well-known/oauth-authorization-server";
    public const string JsonWebKeySetPath = "/.well-known/jwks";

    private static readonly string[] MetadataPaths =
    [
        DiscoveryPath, AuthorizationServerMetadataPath, JsonWebKeySetPath
    ];

    private static readonly string[] ProtocolPaths =
    [
        AuthorizePath, TokenPath, UserInfoPath, EndSessionPath, RevocationPath, IntrospectionPath
    ];

    public static bool IsMetadata(PathString path) => Matches(MetadataPaths, path);

    public static bool IsProtocol(PathString path) => Matches(ProtocolPaths, path);

    private static bool Matches(string[] paths, PathString path) =>
        path.Value is { } value && paths.Contains(value.TrimEnd('/'), StringComparer.OrdinalIgnoreCase);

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
                .SetRevocationEndpointUris(RevocationPath)
                .SetIntrospectionEndpointUris(IntrospectionPath)
                .SetConfigurationEndpointUris(
                    DiscoveryPath.TrimStart('/'),
                    AuthorizationServerMetadataPath.TrimStart('/'))
                .SetJsonWebKeySetEndpointUris(JsonWebKeySetPath.TrimStart('/'))
                .AllowClientCredentialsFlow()
                .AllowAuthorizationCodeFlow()
                .AllowRefreshTokenFlow()
                .RequireProofKeyForCodeExchange()
                .RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.OfflineAccess, Scopes.Roles)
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
                    options.TokenValidationParameters.AlgorithmValidator = OidcAlgorithms.IsAllowed;
                })
                .AddEventHandler<OpenIddictServerEvents.ApplyTokenResponseContext>(handler =>
                    handler.UseSingletonHandler<TokenRefusalAudit>())
                .AddEventHandler<OpenIddictServerEvents.ValidateTokenContext>(handler =>
                    handler.UseScopedHandler<RefreshReuseAudit>()
                        .SetOrder(OpenIddictServerHandlers.Protection.ValidateTokenEntry.Descriptor.Order - 500)
                        .SetType(OpenIddictServerHandlerType.Custom));

            server.AddTokenManagement();

            if (settings.MasterKey is null)
            {
                AddFixedKeys(server, settings);
            }

            server.UseAspNetCore()
                .EnableAuthorizationEndpointPassthrough()
                .EnableTokenEndpointPassthrough()
                .EnableUserInfoEndpointPassthrough()
                .EnableEndSessionEndpointPassthrough();
        });

        services.AddSingleton(settings);
        services.AddSingleton<OidcKeyRing>();
        services.AddHostedService<OidcKeyMaintenance>();

        if (settings.MasterKey is not null)
        {
            services.AddSingleton<OidcKeyOptions>();
            services.AddSingleton<IConfigureOptions<OpenIddictServerOptions>>(
                provider => provider.GetRequiredService<OidcKeyOptions>());
            services.AddSingleton<IPostConfigureOptions<OpenIddictServerOptions>>(
                provider => provider.GetRequiredService<OidcKeyOptions>());
            services.AddSingleton<IOptionsChangeTokenSource<OpenIddictServerOptions>>(
                provider => provider.GetRequiredService<OidcKeyRing>());
        }

        return services;
    }

    private static void AddFixedKeys(OpenIddictServerBuilder server, OidcSettings settings)
    {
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
    }
}
