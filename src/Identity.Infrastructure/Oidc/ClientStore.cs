using System.Text.Json;
using Identity.Application.Oidc;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Infrastructure.Oidc;

internal sealed class ClientStore(
    IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes) : IClientStore
{
    private const int DuplicateKeyInUniqueIndex = 2601;
    private const int DuplicateKeyInConstraint = 2627;

    public async Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken) =>
        await applications.FindByClientIdAsync(clientId, cancellationToken) is not null;

    public async Task<bool> IsResourceAsync(string clientId, CancellationToken cancellationToken)
    {
        var application = await applications.FindByClientIdAsync(clientId, cancellationToken);

        if (application is null)
        {
            return false;
        }

        var properties = await applications.GetPropertiesAsync(application, cancellationToken);

        return properties.TryGetValue(ClientProperties.Resource, out var value) && value.ValueKind == JsonValueKind.True;
    }

    public async Task<bool> TryCreateAsync(NewClient client, CancellationToken cancellationToken)
    {
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = client.ClientId,
            ClientSecret = client.Secret,
            ClientType = client.Secret is null ? ClientTypes.Public : ClientTypes.Confidential,
            ConsentType = ConsentTypes.Implicit,
            DisplayName = client.DisplayName,
            ApplicationType = ApplicationTypes.Web
        };

        foreach (var uri in client.RedirectUris)
        {
            descriptor.RedirectUris.Add(new Uri(uri, UriKind.Absolute));
        }

        foreach (var uri in client.PostLogoutRedirectUris)
        {
            descriptor.PostLogoutRedirectUris.Add(new Uri(uri, UriKind.Absolute));
        }

        if (client.RedirectUris.Count > 0)
        {
            AllowPeople(descriptor, client);
        }

        if (client.ServiceScopes.Count > 0)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Token);
            descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
            descriptor.Permissions.UnionWith(client.ServiceScopes.Select(scope => Permissions.Prefixes.Scope + scope));
        }

        if (client.Secret is not null)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Revocation);
        }

        if (client.IsResource)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
            descriptor.Properties[ClientProperties.Resource] = JsonSerializer.SerializeToElement(true);
        }

        if (client.Audiences.Count > 0)
        {
            descriptor.Properties[ClientProperties.Audiences] = JsonSerializer.SerializeToElement(client.Audiences);
        }

        foreach (var scope in client.ServiceScopes)
        {
            await EnsureScopeAsync(scope, cancellationToken);
        }

        try
        {
            await applications.CreateAsync(descriptor, cancellationToken);
            return true;
        }
        catch (DbUpdateException exception) when (IsDuplicate(exception))
        {
            return false;
        }
    }

    private static void AllowPeople(OpenIddictApplicationDescriptor descriptor, NewClient client)
    {
        descriptor.Permissions.UnionWith(
        [
            Permissions.Endpoints.Authorization,
            Permissions.Endpoints.Token,
            Permissions.GrantTypes.AuthorizationCode,
            Permissions.ResponseTypes.Code,
            Permissions.Prefixes.Scope + Scopes.OpenId,
            Permissions.Scopes.Profile,
            Permissions.Scopes.Email
        ]);

        if (client.PostLogoutRedirectUris.Count > 0)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
        }

        if (client.AllowRefresh)
        {
            descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + Scopes.OfflineAccess);
        }

        descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
    }

    private async Task EnsureScopeAsync(string name, CancellationToken cancellationToken)
    {
        if (await scopes.FindByNameAsync(name, cancellationToken) is not null)
        {
            return;
        }

        try
        {
            await scopes.CreateAsync(new OpenIddictScopeDescriptor { Name = name }, cancellationToken);
        }
        catch (DbUpdateException exception) when (IsDuplicate(exception))
        {
        }
    }

    private static bool IsDuplicate(DbUpdateException exception) =>
        exception.InnerException is SqlException { Number: DuplicateKeyInUniqueIndex or DuplicateKeyInConstraint };
}
