using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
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
    public const string Issuer = "https://id.portal.example/";
    public const string CertificatePassphrase = "certificado-de-teste";

    public CapturingLoggerProvider Logs { get; } = new();

    public string KeysPath { get; } = Path.Combine(Path.GetTempPath(), $"auth-tests-{Guid.NewGuid():N}");

    public string CertificatesPath { get; } = Path.Combine(Path.GetTempPath(), $"auth-certs-{Guid.NewGuid():N}");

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
        builder.UseSetting("Oidc:Issuer", Issuer);
        builder.UseSetting("Oidc:SigningCertificate:Path", WriteCertificate("assinatura"));
        builder.UseSetting("Oidc:SigningCertificate:Passphrase", CertificatePassphrase);
        builder.UseSetting("Oidc:EncryptionCertificate:Path", WriteCertificate("cifra"));
        builder.UseSetting("Oidc:EncryptionCertificate:Passphrase", CertificatePassphrase);
        builder.ConfigureLogging(logging =>
        {
            logging.AddProvider(Logs);
        });
        builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(
            new Dictionary<string, string?>
            {
                ["Logging:LogLevel:Default"] = "Trace",
                ["Logging:LogLevel:Microsoft.AspNetCore"] = "Trace",
                ["Logging:LogLevel:Microsoft.EntityFrameworkCore"] = "Trace"
            }));
        builder.ConfigureServices(services => services.AddSingleton<IStartupFilter, FailingEndpointFilter>());
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (disposing && Directory.Exists(KeysPath))
        {
            Directory.Delete(KeysPath, recursive: true);
        }

        if (disposing && Directory.Exists(CertificatesPath))
        {
            Directory.Delete(CertificatesPath, recursive: true);
        }
    }

    private string WriteCertificate(string name)
    {
        Directory.CreateDirectory(CertificatesPath);
        var path = Path.Combine(CertificatesPath, $"{name}.pfx");

        if (!File.Exists(path))
        {
            using var key = RSA.Create(2048);
            var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
            File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, CertificatePassphrase));
        }

        return path;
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
