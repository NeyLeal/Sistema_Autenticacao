using Identity.Application.Mfa;
using Identity.Infrastructure;
using Microsoft.Extensions.Options;

namespace Identity.Api.Commands;

internal static class MfaRecoveryCommand
{
    public const string Name = "recuperar-mfa";
    public const string OperatorConnectionName = "IdentityOperator";

    private const int Success = 0;
    private const int Failure = 1;
    private const int Usage = 2;

    public static async Task<int> RunAsync(string[] args, TextWriter output, bool outputRedirected)
    {
        if (args is not [_, var email, .. var settings])
        {
            await output.WriteLineAsync($"Uso: {Name} <email>");
            await RecordRefusalAsync(args.Skip(1).ToArray(), output);
            return Usage;
        }

        if (outputRedirected)
        {
            await output.WriteLineAsync(
                "A autorização só é mostrada no console do operador. Execute sem redirecionar a saída.");
            await RecordRefusalAsync(settings, output);
            return Failure;
        }

        try
        {
            var builder = WebApplication.CreateBuilder(settings);
            builder.Logging.ClearProviders();
            var connection = builder.Configuration.GetConnectionString(OperatorConnectionName);

            if (string.IsNullOrWhiteSpace(connection))
            {
                await output.WriteLineAsync($"Defina ConnectionStrings:{OperatorConnectionName} com a credencial do operador.");
                await RecordRefusalAsync(settings, output);
                return Failure;
            }

            builder.Configuration["ConnectionStrings:Identity"] = connection;
            builder.Services.AddInfrastructure(builder.Configuration);
            await using var app = builder.Build();

            return await RecoverAsync(app.Services, email, output, CancellationToken.None);
        }
        catch (OptionsValidationException exception)
        {
            await output.WriteLineAsync(exception.Message);
            await RecordRefusalAsync(settings, output);
            return Failure;
        }
        catch (Exception)
        {
            await output.WriteLineAsync("Não foi possível iniciar a recuperação. Verifique o acesso ao banco.");
            return Failure;
        }
    }

    private static async Task RecordRefusalAsync(string[] settings, TextWriter output)
    {
        try
        {
            var builder = WebApplication.CreateBuilder(settings);
            builder.Logging.ClearProviders();
            var connection = builder.Configuration.GetConnectionString(OperatorConnectionName);

            if (!string.IsNullOrWhiteSpace(connection))
            {
                builder.Configuration["ConnectionStrings:Identity"] = connection;
            }

            builder.Services.AddInfrastructure(builder.Configuration);
            await using var app = builder.Build();
            await using var scope = app.Services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<OperationalRecovery>().RefuseAsync();
        }
        catch (Exception exception)
        {
            await output.WriteLineAsync(
                $"ATENÇÃO: a recusa não foi registrada na trilha de auditoria ({exception.GetType().Name}).");
        }
    }

    public static async Task<int> RecoverAsync(
        IServiceProvider services,
        string email,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<OperationalRecovery>()
            .StartAsync(email, cancellationToken);

        if (result.Status != MfaStatus.Done)
        {
            await output.WriteLineAsync("Conta ativa não encontrada para o e-mail informado.");
            return Failure;
        }

        await output.WriteLineAsync(
            "Recuperação iniciada: fatores, códigos, sessões e autorizações da conta foram revogados.");
        await output.WriteLineAsync(
            "Entregue a autorização abaixo uma única vez, somente depois de conferida a identidade:");
        await output.WriteLineAsync(result.Token);
        return Success;
    }
}
