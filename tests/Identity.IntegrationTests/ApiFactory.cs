using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Identity.IntegrationTests;

internal sealed class ApiFactory(string connectionString, string environment = "Production") : WebApplicationFactory<Program>
{
    public const string FailingPath = "/test/failure";
    public const string FailureMessage = "forced-failure-detail";
    public const string UnreachableConnectionString =
        "Server=127.0.0.1,1;Database=UnreachableCatalog;Integrated Security=True;Connect Timeout=2";

    public const string PublicOrigin = "https://portal.example";

    public CapturingLoggerProvider Logs { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(environment);
        builder.UseSetting("ConnectionStrings:Identity", connectionString);
        builder.UseSetting("Registration:PublicOrigin", PublicOrigin);
        builder.UseSetting("Smtp:Host", "127.0.0.1");
        builder.UseSetting("Smtp:Port", "1");
        builder.UseSetting("Smtp:Sender", "no-reply@portal.example");
        builder.ConfigureLogging(logging =>
        {
            logging.AddProvider(Logs);
            logging.AddFilter<CapturingLoggerProvider>(null, LogLevel.Trace);
        });
        builder.ConfigureServices(services => services.AddSingleton<IStartupFilter, FailingEndpointFilter>());
    }

    private sealed class FailingEndpointFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            next(app);
            app.Use((context, following) => context.Request.Path == FailingPath
                ? throw new InvalidOperationException(FailureMessage)
                : following(context));
        };
    }
}
