using Microsoft.AspNetCore.Http.Features;
using Microsoft.Net.Http.Headers;

namespace Identity.Api.Oidc;

internal sealed class ConnectRequestMiddleware(RequestDelegate next)
{
    public const int MaximumTokenBodyBytes = 4096;

    private const string FormContentType = "application/x-www-form-urlencoded";

    public Task InvokeAsync(HttpContext context)
    {
        var path = context.Request.Path;

        if (!path.StartsWithSegments("/connect", StringComparison.OrdinalIgnoreCase))
        {
            return next(context);
        }

        context.Response.Headers[HeaderNames.CacheControl] = "no-store";

        var route = path.Value!.TrimEnd('/');
        var serviceOnly = route.Equals(OidcServer.RevocationPath, StringComparison.OrdinalIgnoreCase)
            || route.Equals(OidcServer.IntrospectionPath, StringComparison.OrdinalIgnoreCase);

        if (serviceOnly && !HttpMethods.IsPost(context.Request.Method))
        {
            context.Response.StatusCode = StatusCodes.Status405MethodNotAllowed;
            return Task.CompletedTask;
        }

        if (!HttpMethods.IsPost(context.Request.Method)
            || !(serviceOnly || route.Equals(OidcServer.TokenPath, StringComparison.OrdinalIgnoreCase)))
        {
            return next(context);
        }

        if (!IsForm(context.Request.ContentType))
        {
            context.Response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
            return Task.CompletedTask;
        }

        if (context.Request.ContentLength is null or > MaximumTokenBodyBytes)
        {
            context.Response.StatusCode = context.Request.ContentLength is null
                ? StatusCodes.Status411LengthRequired
                : StatusCodes.Status413PayloadTooLarge;
            return Task.CompletedTask;
        }

        var limit = context.Features.Get<IHttpMaxRequestBodySizeFeature>();

        if (limit is { IsReadOnly: false })
        {
            limit.MaxRequestBodySize = MaximumTokenBodyBytes;
        }

        return next(context);
    }

    private static bool IsForm(string? contentType) =>
        MediaTypeHeaderValue.TryParse(contentType, out var parsed)
        && string.Equals(parsed.MediaType.Value, FormContentType, StringComparison.OrdinalIgnoreCase);
}
