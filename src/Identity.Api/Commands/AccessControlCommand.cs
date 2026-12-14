using Identity.Application.AccessControl;
using Identity.Infrastructure;
using Microsoft.Extensions.Options;

namespace Identity.Api.Commands;

internal static class AccessControlCommand
{
    public const string Name = "gerir-autorizacao";

    public const int Success = 0;
    public const int Failure = 1;
    public const int Usage = 2;

    private const string UsageText =
        $"""
        uso: {Name} criar-permissao <recurso> <permissao>
             {Name} criar-papel <recurso> <papel>
             {Name} incluir-permissao <recurso> <papel> <permissao>
             {Name} retirar-permissao <recurso> <papel> <permissao>
             {Name} atribuir-papel <recurso> <papel> <e-mail> [<organizacao-id>]
             {Name} remover-papel <recurso> <papel> <e-mail> [<organizacao-id>]
             {Name} listar <recurso> [<e-mail> [<organizacao-id>]]
             {Name} permitir-papeis <client-id>
             {Name} retirar-papeis <client-id>
        """;

    public static async Task<int> RunAsync(string[] arguments, TextWriter output)
    {
        try
        {
            var builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.Logging.AddConsole(console => console.LogToStandardErrorThreshold = LogLevel.Trace);
            builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
            builder.Logging.AddFilter("OpenIddict", LogLevel.Warning);
            builder.Services.AddInfrastructure(builder.Configuration);

            await using var app = builder.Build();

            return await ExecuteAsync(app.Services, arguments, output, CancellationToken.None);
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

    public static async Task<int> ExecuteAsync(
        IServiceProvider services,
        string[] arguments,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        var access = scope.ServiceProvider.GetRequiredService<ManageAccess>();
        Guid? organizationId = null;

        var change = arguments switch
        {
            [Name, "criar-permissao", var resource, var permission] =>
                access.CreatePermissionAsync(resource, permission, cancellationToken),
            [Name, "criar-papel", var resource, var role] =>
                access.CreateRoleAsync(resource, role, cancellationToken),
            [Name, "incluir-permissao", var resource, var role, var permission] =>
                access.IncludePermissionAsync(resource, role, permission, cancellationToken),
            [Name, "retirar-permissao", var resource, var role, var permission] =>
                access.ExcludePermissionAsync(resource, role, permission, cancellationToken),
            [Name, "atribuir-papel", var resource, var role, var email, .. var rest]
                when TryOrganization(rest, out organizationId) =>
                access.AssignRoleAsync(resource, role, email, organizationId, cancellationToken),
            [Name, "remover-papel", var resource, var role, var email, .. var rest]
                when TryOrganization(rest, out organizationId) =>
                access.RemoveRoleAsync(resource, role, email, organizationId, cancellationToken),
            [Name, "permitir-papeis", var client] => access.SetRolesScopeAsync(client, true, cancellationToken),
            [Name, "retirar-papeis", var client] => access.SetRolesScopeAsync(client, false, cancellationToken),
            _ => null
        };

        if (change is not null)
        {
            var status = await change;
            await output.WriteLineAsync(Describe(status));

            return status is AccessStatus.Applied or AccessStatus.Unchanged ? Success : Failure;
        }

        if (arguments is [Name, "listar", var listed])
        {
            return await ListAsync(access, listed, null, null, output, cancellationToken);
        }

        if (arguments is [Name, "listar", var assigned, var person, .. var organization]
            && TryOrganization(organization, out organizationId))
        {
            return await ListAsync(access, assigned, person, organizationId, output, cancellationToken);
        }

        await output.WriteLineAsync(UsageText);
        return Usage;
    }

    private static async Task<int> ListAsync(
        ManageAccess access,
        string resource,
        string? email,
        Guid? organizationId,
        TextWriter output,
        CancellationToken cancellationToken)
    {
        var (status, catalog) = await access.ListAsync(resource, email, organizationId, cancellationToken);

        if (catalog is null)
        {
            await output.WriteLineAsync(Describe(status));
            return Failure;
        }

        await output.WriteLineAsync($"permissoes: {string.Join(' ', catalog.Permissions)}");

        foreach (var role in catalog.Roles)
        {
            await output.WriteLineAsync($"papel {role.Name}: {string.Join(' ', role.Permissions)}");
        }

        return Success;
    }

    private static bool TryOrganization(string[] rest, out Guid? organizationId)
    {
        organizationId = null;

        if (rest.Length == 0)
        {
            return true;
        }

        if (rest.Length != 1 || !Guid.TryParse(rest[0], out var parsed))
        {
            return false;
        }

        organizationId = parsed;
        return true;
    }

    private static string Describe(AccessStatus status) => status switch
    {
        AccessStatus.Applied => "alteracao_aplicada",
        AccessStatus.Unchanged => "sem_alteracao",
        AccessStatus.InvalidName => "nome_invalido",
        AccessStatus.InvalidEmail => "email_invalido",
        AccessStatus.UnknownResource => "recurso_inexistente",
        AccessStatus.UnknownClient => "cliente_inexistente",
        AccessStatus.NotInteractive => "cliente_sem_fluxo_de_pessoa",
        AccessStatus.UnknownRole => "papel_inexistente",
        AccessStatus.UnknownPermission => "permissao_inexistente",
        AccessStatus.UnknownAccount => "conta_inexistente",
        AccessStatus.NotMember => "sem_vinculo_com_a_organizacao",
        AccessStatus.AmbiguousOrganization => "informe_a_organizacao",
        _ => "conflito_repita_o_comando"
    };
}
