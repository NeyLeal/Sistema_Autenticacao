using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Identity.Application.Oidc;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

internal static class OidcKeyHarness
{
    public const string RevocationPath = "/connect/revoke";
    public const string IntrospectionPath = "/connect/introspect";
    public const string ServiceScope = "pedidos.ler";

    public static Dictionary<string, string> Managed(string masterKey) => new()
    {
        ["Oidc:MasterKey"] = masterKey,
        ["Oidc:SigningCertificate:Path"] = string.Empty,
        ["Oidc:EncryptionCertificate:Path"] = string.Empty
    };

    public static string NewMasterKey() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

    public static async Task<ClientRegistrationResult> RegisterAsync(
        this OidcHarness oidc,
        ClientRegistrationRequest request)
    {
        await using var scope = oidc.Host.Services.CreateAsyncScope();

        return await new RegisterClient(
                scope.ServiceProvider.GetRequiredService<IClientStore>(), allowLoopbackHttp: false)
            .HandleAsync(request, TestContext.Current.CancellationToken);
    }

    public static async Task<(string Id, string Secret)> RegisterResourceAsync(this OidcHarness oidc)
    {
        var id = $"api-{Guid.NewGuid():N}"[..20];
        var result = await oidc.RegisterAsync(
            new ClientRegistrationRequest(id, "Recurso", true, false, [], [], IsResource: true));
        Assert.Equal(ClientRegistrationStatus.Registered, result.Status);

        return (id, result.Secret!);
    }

    public static async Task<(string Id, string Secret)> RegisterServiceAsync(
        this OidcHarness oidc,
        string audience,
        string? clientId = null)
    {
        var id = clientId ?? $"svc-{Guid.NewGuid():N}"[..20];
        var result = await oidc.RegisterAsync(new ClientRegistrationRequest(
            id, "Serviço", true, false, [], [], Audiences: [audience], ServiceScopes: [ServiceScope]));
        Assert.Equal(ClientRegistrationStatus.Registered, result.Status);

        return (id, result.Secret!);
    }

    public static async Task<(string Id, string Secret)> RegisterApplicationAsync(
        this OidcHarness oidc,
        params string[] audiences)
    {
        var id = $"web-{Guid.NewGuid():N}"[..20];
        var result = await oidc.RegisterAsync(new ClientRegistrationRequest(
            id, "Aplicativo", true, true, [OidcHarness.Redirect], [], Audiences: audiences));
        Assert.Equal(ClientRegistrationStatus.Registered, result.Status);

        return (id, result.Secret!);
    }

    public static async Task<JsonElement> LoginAsAsync(this OidcHarness oidc, (string Id, string Secret) client)
    {
        var authorized = await oidc.AuthorizeForCodeAsync(oidc.AuthorizeQuery(clientId: client.Id));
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

    public static Task<(HttpStatusCode Status, JsonElement Body, string Raw)> RefreshAsAsync(
        this OidcHarness oidc,
        (string Id, string Secret) client,
        string refreshToken) =>
        oidc.ExchangeAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = refreshToken,
                ["client_id"] = client.Id,
                ["client_secret"] = client.Secret
            },
            withClient: false);

    public static Task<(HttpStatusCode Status, JsonElement Body, string Raw)> ServiceTokenAsync(
        this OidcHarness oidc,
        (string Id, string Secret) client,
        string scope = ServiceScope) =>
        oidc.ExchangeAsync(
            new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = scope,
                ["client_id"] = client.Id,
                ["client_secret"] = client.Secret
            },
            withClient: false);

    public static async Task<(HttpStatusCode Status, string Raw)> PostTokenAsync(
        this OidcHarness oidc,
        string path,
        (string Id, string? Secret) client,
        string token)
    {
        var form = new Dictionary<string, string> { ["token"] = token, ["client_id"] = client.Id };

        if (client.Secret is not null)
        {
            form["client_secret"] = client.Secret;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(form) };
        using var response = await oidc.Browser.SendAsync(request);

        Assert.True(response.Headers.CacheControl?.NoStore);

        return (response.StatusCode, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    public static async Task<bool> IsActiveAsync(
        this OidcHarness oidc,
        (string Id, string Secret) resource,
        string token)
    {
        var (status, raw) = await oidc.PostTokenAsync(IntrospectionPath, resource, token);
        Assert.Equal(HttpStatusCode.OK, status);

        return JsonDocument.Parse(raw).RootElement.GetProperty("active").GetBoolean();
    }

    public static async Task<(HttpStatusCode Status, JsonElement[] Keys)> PublishedKeysAsync(this OidcHarness oidc)
    {
        using var response = await oidc.Browser.SendAsync(HttpMethod.Get, "/.well-known/jwks");

        if (response.StatusCode != HttpStatusCode.OK)
        {
            return (response.StatusCode, []);
        }

        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        return (response.StatusCode, [.. JsonDocument.Parse(raw).RootElement.GetProperty("keys").EnumerateArray()]);
    }

    public static async Task<string[]> KeyIdsAsync(this OidcHarness oidc)
    {
        var (status, keys) = await oidc.PublishedKeysAsync();
        Assert.Equal(HttpStatusCode.OK, status);

        return [.. keys.Select(key => key.GetProperty("kid").GetString()!).Order(StringComparer.Ordinal)];
    }

    public static string KeyIdOf(string jwt)
    {
        var header = jwt.Split('.')[0].Replace('-', '+').Replace('_', '/');
        var bytes = Convert.FromBase64String(header.PadRight(header.Length + ((4 - (header.Length % 4)) % 4), '='));

        return JsonDocument.Parse(Encoding.UTF8.GetString(bytes)).RootElement.GetProperty("kid").GetString()!;
    }

    public static string Text(this JsonElement body, string name) => body.GetProperty(name).GetString()!;
}
