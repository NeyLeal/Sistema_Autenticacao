using Identity.Application.Registrations;
using Identity.Infrastructure;
using Microsoft.Extensions.Options;

namespace Identity.Api.Commands;

internal static class InvitationCommand
{
    public const string Name = "convidar-administrador";

    public const int Success = 0;
    public const int Failure = 1;
    public const int Usage = 2;

    public static async Task<int> RunAsync(string[] arguments, TextWriter output)
    {
        if (arguments is not [Name, var email])
        {
            await output.WriteLineAsync($"uso: {Name} <e-mail>");
            return Usage;
        }

        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.Services.AddInfrastructure(builder.Configuration);

            await using var app = builder.Build();

            return await InviteAsync(app.Services, email, output, CancellationToken.None);
        }
        catch (OptionsValidationException exception)
        {
            await output.WriteLineAsync($"configuracao_invalida: {string.Join(' ', exception.Failures)}");
            return Failure;
        }
        catch (Exception exception)
        {
            await output.WriteLineAsync($"erro_inesperado: {exception.GetType().Name}");
            return Failure;
        }
    }

    public static async Task<int> InviteAsync(
        IServiceProvider services,
        string email,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        var status = await scope.ServiceProvider
            .GetRequiredService<InviteAdministrator>()
            .HandleAsync(email, cancellationToken);

        await output.WriteLineAsync(status switch
        {
            InvitationStatus.Sent => "convite enviado",
            InvitationStatus.InvalidEmail => "email_invalido",
            InvitationStatus.ExistingAccount => "conta_existente",
            InvitationStatus.NotDelivered => "falha_no_envio",
            _ => "convite_nao_registrado"
        });

        return status == InvitationStatus.Sent ? Success : Failure;
    }
}
