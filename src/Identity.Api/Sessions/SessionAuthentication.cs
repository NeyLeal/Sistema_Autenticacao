using System.Security.Claims;
using Identity.Api.Mfa;
using Identity.Application.Sessions;
using Identity.Domain.Security;
using Identity.Domain.Sessions;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;

namespace Identity.Api.Sessions;

internal static class SessionAuthentication
{
    public const string Scheme = "Session";
    public const string CookieName = "__Host-sessao";
    public const string AntiforgeryCookieName = "__Host-antiforgery";
    public const string AntiforgeryHeaderName = "X-CSRF-TOKEN";

    private static readonly TimeSpan TicketMargin = TimeSpan.FromHours(1);
    private static readonly object AccountKey = new();

    public static IServiceCollection AddSessionAuthentication(this IServiceCollection services)
    {
        services.AddAuthentication(Scheme).AddCookie(Scheme, options =>
        {
            options.Cookie.Name = CookieName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.Path = "/";
            options.ExpireTimeSpan = AccountSession.AbsoluteLifetime + TicketMargin;
            options.SlidingExpiration = false;
            options.Events.OnValidatePrincipal = ValidateAsync;
            options.Events.OnRedirectToLogin = context =>
                Answer(context.Response, StatusCodes.Status401Unauthorized);
            options.Events.OnRedirectToAccessDenied = context =>
                Answer(context.Response, StatusCodes.Status403Forbidden);
        }).AddPendingCookie();
        services.AddAuthorizationBuilder()
            .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
        services.AddAntiforgery(options =>
        {
            options.HeaderName = AntiforgeryHeaderName;
            options.SuppressReadingTokenFromFormBody = true;
            options.SuppressXFrameOptionsHeader = true;
            options.Cookie.Name = AntiforgeryCookieName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.Path = "/";
        });

        return services;
    }

    public static ClaimsPrincipal PrincipalFor(string sessionToken) =>
        new(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, sessionToken)], Scheme));

    public static string? SessionToken(ClaimsPrincipal principal) =>
        principal.FindFirstValue(ClaimTypes.NameIdentifier);

    public static SignedInAccount? Account(HttpContext context) =>
        context.Items.TryGetValue(AccountKey, out var account) ? account as SignedInAccount : null;

    private static async Task ValidateAsync(CookieValidatePrincipalContext context)
    {
        var http = context.HttpContext;
        SignedInAccount? account = null;

        if (context.Principal is { } principal && OpaqueToken.TryHash(SessionToken(principal), out var hash))
        {
            var services = http.RequestServices;
            account = await services.GetRequiredService<ISessionStore>().UseAsync(
                hash,
                services.GetRequiredService<TimeProvider>().GetUtcNow(),
                http.RequestAborted);
        }

        if (account is null)
        {
            context.RejectPrincipal();
            context.Options.CookieManager.DeleteCookie(http, CookieName, context.Options.Cookie.Build(http));
            return;
        }

        http.Items[AccountKey] = account;
    }

    private static Task Answer(HttpResponse response, int statusCode)
    {
        response.StatusCode = statusCode;
        return Task.CompletedTask;
    }
}
