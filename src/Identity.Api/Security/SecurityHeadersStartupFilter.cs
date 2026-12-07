using Microsoft.Net.Http.Headers;

namespace Identity.Api.Security;

internal sealed class SecurityHeadersStartupFilter(IHostEnvironment environment) : IStartupFilter
{
    private const string ContentSecurityPolicy = "default-src 'none'; frame-ancestors 'none'";
    private const string ContentTypeOptions = "nosniff";
    private const string ReferrerPolicy = "no-referrer";
    private const string FrameOptions = "DENY";

    private static readonly TimeSpan StrictTransportSecurityAge = TimeSpan.FromDays(365);

    private static readonly string StrictTransportSecurity =
        $"max-age={(long)StrictTransportSecurityAge.TotalSeconds}";

    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        var enforceTransportSecurity = !environment.IsDevelopment();

        app.Use((context, following) =>
        {
            context.Response.OnStarting(() =>
            {
                Apply(context, enforceTransportSecurity);
                return Task.CompletedTask;
            });

            return following(context);
        });

        next(app);
    };

    private static void Apply(HttpContext context, bool enforceTransportSecurity)
    {
        var headers = context.Response.Headers;
        headers[HeaderNames.ContentSecurityPolicy] = ContentSecurityPolicy;
        headers[HeaderNames.XContentTypeOptions] = ContentTypeOptions;
        headers["Referrer-Policy"] = ReferrerPolicy;
        headers[HeaderNames.XFrameOptions] = FrameOptions;

        if (enforceTransportSecurity && context.Request.IsHttps)
        {
            headers[HeaderNames.StrictTransportSecurity] = StrictTransportSecurity;
        }
    }
}
