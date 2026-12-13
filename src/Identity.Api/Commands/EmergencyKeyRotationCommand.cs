using Identity.Api.Oidc;
using Identity.Application.Oidc;
using Identity.Domain.Oidc;
using Identity.Infrastructure;
using Identity.Infrastructure.Oidc;

namespace Identity.Api.Commands;

internal static class EmergencyKeyRotationCommand
{
    public const string Name = "rotacionar-chaves-emergencia";

    public const int Success = 0;
    public const int Failure = 1;
    public const int Usage = 2;

    public static async Task<int> RunAsync(string[] arguments, TextWriter output)
    {
        if (arguments.Length != 1)
        {
            await output.WriteLineAsync($"uso: {Name}");
            return Usage;
        }

        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.Logging.AddConsole(console => console.LogToStandardErrorThreshold = LogLevel.Trace);
            builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
            builder.Logging.AddFilter("OpenIddict", LogLevel.Warning);
            builder.Services.AddInfrastructure(builder.Configuration);

            await using var app = builder.Build();
            var settings = OidcSettings.Read(builder.Configuration, builder.Environment);

            return await RotateAsync(app.Services, settings, output, CancellationToken.None);
        }
        catch (Exception exception)
        {
            await output.WriteLineAsync($"erro_inesperado: {exception.GetType().Name}");
            return Failure;
        }
    }

    public static async Task<int> RotateAsync(
        IServiceProvider services,
        OidcSettings settings,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        var logger = services.GetRequiredService<ILoggerFactory>()
            .CreateLogger("Identity.Api.Commands.EmergencyKeyRotation");

        if (settings.MasterKey is null)
        {
            OidcAudit.EmergencyRotationFailed(logger, "chave_mestra_ausente");
            await output.WriteLineAsync($"configuracao_invalida: {OidcSettings.MasterKeySetting} ausente");
            return Failure;
        }

        OidcKey[] replacements = [];

        try
        {
            var protector = new OidcKeyProtector(settings.MasterKey, settings.Issuer);
            await using var scope = services.CreateAsyncScope();
            var store = scope.ServiceProvider.GetRequiredService<IOidcKeyStore>();
            var now = scope.ServiceProvider.GetRequiredService<TimeProvider>().GetUtcNow();

            await store.ReplaceAllAsync(
                current =>
                {
                    var generation = KeyRotationPolicy.NextGeneration(current.ProvisionedGeneration, current.Keys);

                    return replacements =
                    [
                        .. Enum.GetValues<OidcKeyPurpose>().Select(purpose =>
                            protector.Create(purpose, generation, now, now, emergency: true))
                    ];
                },
                now,
                cancellationToken);
        }
        catch (Exception exception) when (!cancellationToken.IsCancellationRequested)
        {
            OidcAudit.EmergencyRotationFailed(logger, exception.GetType().Name);
            await output.WriteLineAsync($"rotacao_nao_concluida: {exception.GetType().Name}");
            return Failure;
        }

        OidcAudit.EmergencyRotation(logger, replacements[0].Id, replacements[1].Id);
        await output.WriteLineAsync("chaves substituídas; autorizações e tokens revogados");

        return Success;
    }
}
