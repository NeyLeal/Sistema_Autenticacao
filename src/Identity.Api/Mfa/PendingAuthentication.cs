using System.Security.Claims;
using Identity.Domain.Mfa;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace Identity.Api.Mfa;

internal static class PendingAuthentication
{
    public const string Scheme = "PendingMfa";
    public const string CookieName = "__Host-mfa";

    public static AuthenticationBuilder AddPendingCookie(this AuthenticationBuilder authentication) =>
        authentication.AddCookie(Scheme, options =>
        {
            options.Cookie.Name = CookieName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.Cookie.Path = "/";
            options.ExpireTimeSpan = MfaChallenge.PendingLifetime;
            options.SlidingExpiration = false;
            options.Events.OnRedirectToLogin = context =>
                Answer(context.Response, StatusCodes.Status401Unauthorized);
            options.Events.OnRedirectToAccessDenied = context =>
                Answer(context.Response, StatusCodes.Status403Forbidden);
        });

    public static Task SignInPendingAsync(this HttpContext context, string token) =>
        context.SignInAsync(
            Scheme,
            new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, token)], Scheme)));

    public static async Task<string?> PendingTokenAsync(this HttpContext context)
    {
        var result = await context.AuthenticateAsync(Scheme);

        return result.Principal?.FindFirstValue(ClaimTypes.NameIdentifier);
    }

    private static Task Answer(HttpResponse response, int statusCode)
    {
        response.StatusCode = statusCode;
        return Task.CompletedTask;
    }
}
