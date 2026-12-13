using Identity.Api.Oidc;
using Identity.Application.Oidc;
using Identity.Infrastructure;
using Microsoft.Extensions.Options;

namespace Identity.Api.Commands;

internal static class ClientRegistrationCommand
{
    public const string Name = "registrar-cliente";

    public const int Success = 0;
    public const int Failure = 1;
    public const int Usage = 2;

    private const string UsageText =
        $"uso: {Name} <client-id> <publico|confidencial> <nome> <redirect-uri>[,<redirect-uri>...] [<logout-uri>[,<logout-uri>...]] [--refresh]";

    public static async Task<int> RunAsync(string[] arguments, TextWriter output)
    {
        if (!TryParse(arguments, out var request))
        {
            await output.WriteLineAsync(UsageText);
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

            return await RegisterAsync(
                app.Services,
                request,
                builder.Environment.IsDevelopment(),
                output,
                CancellationToken.None);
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

    public static async Task<int> RegisterAsync(
        IServiceProvider services,
        ClientRegistrationRequest request,
        bool allowLoopbackHttp,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        var result = await new RegisterClient(
            scope.ServiceProvider.GetRequiredService<IClientStore>(),
            allowLoopbackHttp).HandleAsync(request, cancellationToken);

        await output.WriteLineAsync(result.Status switch
        {
            ClientRegistrationStatus.Registered => "cliente registrado",
            ClientRegistrationStatus.InvalidClientId => "client_id_invalido",
            ClientRegistrationStatus.InvalidDisplayName => "nome_invalido",
            ClientRegistrationStatus.InvalidRedirectUri => "uri_invalida",
            ClientRegistrationStatus.DuplicateClientId => "client_id_existente",
            _ => "cliente_nao_registrado"
        });

        if (result.Status != ClientRegistrationStatus.Registered)
        {
            return Failure;
        }

        var audit = services.GetRequiredService<ILoggerFactory>().CreateLogger("Identity.Api.Commands.RegisterClient");
        var clientType = request.Confidential ? "confidencial" : "publico";
        OidcAudit.ClientRegistered(audit, request.ClientId ?? string.Empty, clientType);

        if (result.Secret is not null)
        {
            await output.WriteLineAsync($"segredo: {result.Secret}");
            await output.WriteLineAsync("guarde o segredo agora; ele não será exibido de novo");
        }

        return Success;
    }

    private static bool TryParse(string[] arguments, out ClientRegistrationRequest request)
    {
        request = new ClientRegistrationRequest(null, null, false, false, [], []);

        var refresh = arguments.Contains("--refresh", StringComparer.Ordinal);
        var positional = arguments.Where(argument => argument != "--refresh").ToArray();

        if (positional is not [Name, var clientId, var type, var name, var redirects, ..]
            || positional.Length > 6
            || type is not ("publico" or "confidencial"))
        {
            return false;
        }

        request = new ClientRegistrationRequest(
            clientId,
            name,
            type == "confidencial",
            refresh,
            Split(redirects),
            positional.Length == 6 ? Split(positional[5]) : []);

        return true;
    }

    private static string[] Split(string value) =>
        value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
