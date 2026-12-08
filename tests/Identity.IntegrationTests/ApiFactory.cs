using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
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

    public string KeysPath { get; } = Path.Combine(Path.GetTempPath(), $"auth-tests-{Guid.NewGuid():N}");

    protected override IHost CreateHost(IHostBuilder builder)
    {
        var observed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        builder.ConfigureServices(services => services.AddSingleton<IHostLifetime>(new GatedLifetime(observed.Task)));
        var host = builder.Build();
        var starting = host.StartAsync();
        observed.SetResult();
        starting.GetAwaiter().GetResult();

        return host;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment(environment);
        builder.UseSetting("ConnectionStrings:Identity", connectionString);
        builder.UseSetting("Registration:PublicOrigin", PublicOrigin);
        builder.UseSetting("Smtp:Host", "127.0.0.1");
        builder.UseSetting("Smtp:Port", "1");
        builder.UseSetting("Smtp:Sender", "no-reply@portal.example");
        builder.UseSetting("DataProtection:KeysPath", KeysPath);
        builder.ConfigureLogging(logging =>
        {
            logging.AddProvider(Logs);
            logging.AddFilter<CapturingLoggerProvider>(null, LogLevel.Trace);
        });
        builder.ConfigureServices(services => services.AddSingleton<IStartupFilter, FailingEndpointFilter>());
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (disposing && Directory.Exists(KeysPath))
        {
            Directory.Delete(KeysPath, recursive: true);
        }
    }

    private sealed class GatedLifetime(Task observed) : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => observed.WaitAsync(cancellationToken);

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    private sealed class FailingEndpointFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, following) =>
            {
                if (context.Request.Path == FailingPath)
                {
                    context.SetEndpoint(new Endpoint(
                        _ => throw new InvalidOperationException(FailureMessage),
                        new EndpointMetadataCollection(new AllowAnonymousAttribute()),
                        FailingPath));
                }

                return following(context);
            });
            next(app);
        };
    }
}
