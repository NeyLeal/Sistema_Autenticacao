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

    private const string RefreshOption = "--refresh";
    private const string ResourceOption = "--recurso";
    private const string AudiencesOption = "--audiencias=";
    private const string ServiceOption = "--servico=";

    private const string UsageText =
        $"uso: {Name} <client-id> <publico|confidencial> <nome> [<redirect-uri>[,<redirect-uri>...] [<logout-uri>[,<logout-uri>...]]] [--refresh] [--recurso] [--audiencias=<client-id>[,...]] [--servico=<escopo>[,...]]";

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
            ClientRegistrationStatus.InvalidAudience => "audiencia_invalida",
            ClientRegistrationStatus.InvalidServiceScope => "escopo_de_servico_invalido",
            ClientRegistrationStatus.InvalidCombination => "combinacao_invalida",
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

        var refresh = false;
        var resource = false;
        string[]? audiences = null;
        string[]? serviceScopes = null;
        var positional = new List<string>();

        foreach (var argument in arguments)
        {
            if (argument == RefreshOption)
            {
                refresh = true;
            }
            else if (argument == ResourceOption)
            {
                resource = true;
            }
            else if (argument.StartsWith(AudiencesOption, StringComparison.Ordinal))
            {
                audiences = Split(argument[AudiencesOption.Length..]);
            }
            else if (argument.StartsWith(ServiceOption, StringComparison.Ordinal))
            {
                serviceScopes = Split(argument[ServiceOption.Length..]);
            }
            else if (argument.StartsWith("--", StringComparison.Ordinal))
            {
                return false;
            }
            else
            {
                positional.Add(argument);
            }
        }

        if (positional.Count is < 4 or > 6
            || positional[0] != Name
            || positional[2] is not ("publico" or "confidencial")
            || (positional.Count == 4 && !resource && serviceScopes is null))
        {
            return false;
        }

        request = new ClientRegistrationRequest(
            positional[1],
            positional[3],
            positional[2] == "confidencial",
            refresh,
            positional.Count > 4 ? Split(positional[4]) : [],
            positional.Count > 5 ? Split(positional[5]) : [],
            resource,
            audiences,
            serviceScopes);

        return true;
    }

    private static string[] Split(string value) =>
        value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
