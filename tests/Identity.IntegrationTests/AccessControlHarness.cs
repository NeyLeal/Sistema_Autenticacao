using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Identity.Api.Commands;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.IntegrationTests;

internal sealed record AccessScenario(
    (string Id, string Secret) Resource,
    (string Id, string Secret) Client);

internal static class AccessControlHarness
{
    public const string DecisionPath = "/api/v1/autorizacao/decisao";
    public const string RolesScope = "openid email roles offline_access";
    public const string Role = "gestor";

    public static async Task<(int Code, string Output)> ManageAsync(this OidcHarness oidc, params string[] arguments)
    {
        await using var output = new StringWriter();
        var code = await AccessControlCommand.ExecuteAsync(
            oidc.Host.Services,
            [AccessControlCommand.Name, .. arguments],
            output,
            TestContext.Current.CancellationToken);

        return (code, output.ToString().Trim());
    }

    public static async Task ApplyAsync(this OidcHarness oidc, params string[] arguments)
    {
        var (code, output) = await oidc.ManageAsync(arguments);

        Assert.True(code == AccessControlCommand.Success, $"{string.Join(' ', arguments)}: {output}");
    }

    public static async Task<(string Id, string Secret)> RegisterResourceWithRoleAsync(
        this OidcHarness oidc,
        string permission)
    {
        var resource = await oidc.RegisterResourceAsync();
        await oidc.ApplyAsync("criar-permissao", resource.Id, permission);
        await oidc.ApplyAsync("criar-papel", resource.Id, Role);
        await oidc.ApplyAsync("incluir-permissao", resource.Id, Role, permission);

        return resource;
    }

    public static async Task<AccessScenario> ArrangeAsync(this OidcHarness oidc, string permission = "pedidos.ler")
    {
        var resource = await oidc.RegisterResourceWithRoleAsync(permission);
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        await oidc.ApplyAsync("permitir-papeis", client.Id);
        await oidc.ApplyAsync("atribuir-papel", resource.Id, Role, oidc.Email);

        return new AccessScenario(resource, client);
    }

    public static async Task<JsonElement> LoginWithScopeAsync(
        this OidcHarness oidc,
        (string Id, string Secret) client,
        string scope = RolesScope)
    {
        var authorized = await oidc.AuthorizeForCodeAsync(oidc.AuthorizeQuery(clientId: client.Id, scope: scope));
        var (status, body, _) = await oidc.ExchangeAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = authorized["code"],
                ["redirect_uri"] = OidcHarness.Redirect,
                ["code_verifier"] = oidc.Verifier,
                ["client_id"] = client.Id,
                ["client_secret"] = client.Secret
            },
            withClient: false);
        Assert.Equal(HttpStatusCode.OK, status);

        return body;
    }

    public static async Task<JsonElement> IntrospectAsync(
        this OidcHarness oidc,
        (string Id, string Secret) resource,
        string token)
    {
        var (status, raw) = await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, resource, token);
        Assert.Equal(HttpStatusCode.OK, status);

        return JsonDocument.Parse(raw).RootElement.Clone();
    }

    public static AuthenticationHeaderValue Basic((string Id, string Secret) client) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{client.Id}:{client.Secret}")));

    public static async Task<HttpResponseMessage> AskAsync(
        this OidcHarness oidc,
        AuthenticationHeaderValue? authorization,
        object body,
        string? address = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, DecisionPath)
        {
            Content = new StringContent(
                body as string ?? JsonSerializer.Serialize(body), Encoding.UTF8, "application/json")
        };
        request.Headers.Authorization = authorization;

        if (address is not null)
        {
            request.Headers.Add(RegistrationHost.RemoteAddressHeader, address);
        }

        return await oidc.Host.Client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    public static async Task<bool> IsPermittedAsync(
        this OidcHarness oidc,
        (string Id, string Secret) resource,
        Guid person,
        string permission = "pedidos.ler",
        Guid? organization = null)
    {
        using var response = await oidc.AskAsync(
            Basic(resource), new { sub = person, permissao = permission, organizacao = organization });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var body = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("permitido", Assert.Single(body.EnumerateObject()).Name);

        return body.GetProperty("permitido").GetBoolean();
    }

    public static async Task<(Guid AccountId, Guid PersonId)> PersonAsync(this AuthDbContext context, string email)
    {
        var account = await context.Users.AsNoTracking()
            .SingleAsync(user => user.Email == email, TestContext.Current.CancellationToken);

        return (account.Id, account.PersonId);
    }

    public static string[] Names(this JsonElement body, string claim)
    {
        if (body.ValueKind != JsonValueKind.Object || !body.TryGetProperty(claim, out var value))
        {
            return [];
        }

        return value.ValueKind == JsonValueKind.Array
            ? [.. value.EnumerateArray().Select(item => item.GetString()!)]
            : [value.GetString()!];
    }
}
