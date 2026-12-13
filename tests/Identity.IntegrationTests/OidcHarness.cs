using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Identity.Api.Commands;
using Identity.Application.Oidc;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

internal sealed class OidcHarness : IAsyncDisposable
{
    public const string Redirect = "https://app.example/callback";
    public const string Logout = "https://app.example/saiu";
    public const string FullScope = "openid email offline_access";

    private OidcHarness(RegistrationHost host, Browser browser)
    {
        Host = host;
        Browser = browser;
        var suffix = Guid.NewGuid().ToString("N")[..12];
        ClientId = $"app-{suffix}";
        Email = $"pessoa-{suffix}@example.com";
    }

    public string ClientId { get; }

    public string Email { get; }

    public RegistrationHost Host { get; }

    public Browser Browser { get; }

    public string Secret { get; private set; } = string.Empty;

    public string Verifier { get; private set; } = string.Empty;

    public static async Task<OidcHarness> StartAsync(
        string connectionString,
        Dictionary<string, string>? settings = null,
        bool register = true,
        bool signIn = true,
        bool refresh = true,
        bool account = true,
        Action<IServiceCollection>? configureServices = null)
    {
        var host = new RegistrationHost(connectionString, settings, configureServices: configureServices);
        var harness = new OidcHarness(host, host.CreateBrowser());

        if (register)
        {
            await harness.RegisterClientAsync(harness.ClientId, refresh);
        }

        if (account)
        {
            await host.CreateAccountAsync(harness.Email);
        }

        if (signIn)
        {
            Assert.Equal(HttpStatusCode.NoContent, await harness.Browser.TrySignInAsync(harness.Email));
        }

        return harness;
    }

    public static string ChallengeFor(string verifier) =>
        Base64UrlTextEncoder.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    public async Task<ClientRegistrationResult> RegisterClientAsync(string clientId, bool refresh)
    {
        await using var scope = Host.Services.CreateAsyncScope();
        var result = await new RegisterClient(
            scope.ServiceProvider.GetRequiredService<IClientStore>(), allowLoopbackHttp: false).HandleAsync(
            new ClientRegistrationRequest(clientId, "Aplicativo de teste", true, refresh, [Redirect], [Logout]),
            TestContext.Current.CancellationToken);

        Assert.Equal(ClientRegistrationStatus.Registered, result.Status);

        if (clientId == ClientId)
        {
            Secret = result.Secret!;
        }

        return result;
    }

    public string AuthorizeQuery(
        string? challenge = null,
        string scope = FullScope,
        string state = "estado-1",
        string nonce = "nonce-1",
        string redirect = Redirect,
        string? clientId = null,
        string responseType = "code",
        string method = "S256",
        IEnumerable<KeyValuePair<string, string>>? extra = null)
    {
        Verifier = Base64UrlTextEncoder.Encode(RandomNumberGenerator.GetBytes(32));
        var parameters = new List<KeyValuePair<string, string>>
        {
            new("client_id", clientId ?? ClientId),
            new("redirect_uri", redirect),
            new("response_type", responseType),
            new("scope", scope),
            new("state", state),
            new("nonce", nonce)
        };

        if (challenge != string.Empty)
        {
            parameters.Add(new("code_challenge", challenge ?? ChallengeFor(Verifier)));
            parameters.Add(new("code_challenge_method", method));
        }

        parameters.AddRange(extra ?? []);

        return string.Join('&', parameters.Select(pair =>
            $"{Uri.EscapeDataString(pair.Key)}={Uri.EscapeDataString(pair.Value)}"));
    }

    public async Task<HttpResponseMessage> AuthorizeAsync(string query) =>
        await Browser.SendAsync(HttpMethod.Get, $"/connect/authorize?{query}");

    public async Task<Dictionary<string, string>> AuthorizeForCodeAsync(string? query = null)
    {
        using var response = await AuthorizeAsync(query ?? AuthorizeQuery());
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);

        return Parameters(response.Headers.Location!);
    }

    public async Task<(HttpStatusCode Status, JsonElement Body, string Raw)> ExchangeAsync(
        Dictionary<string, string> form,
        bool withClient = true)
    {
        if (withClient)
        {
            form.TryAdd("client_id", ClientId);
            form.TryAdd("client_secret", Secret);
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new FormUrlEncodedContent(form)
        };
        using var response = await Browser.SendAsync(request);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.True(response.Headers.CacheControl?.NoStore);

        return (response.StatusCode, JsonDocument.Parse(raw).RootElement.Clone(), raw);
    }

    public Task<(HttpStatusCode Status, JsonElement Body, string Raw)> ExchangeCodeAsync(
        string code,
        string? verifier = null,
        string redirect = Redirect) =>
        ExchangeAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = redirect,
            ["code_verifier"] = verifier ?? Verifier
        });

    public Task<(HttpStatusCode Status, JsonElement Body, string Raw)> RefreshAsync(string refreshToken) =>
        ExchangeAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken
        });

    public async Task<JsonElement> LoginAsync(string scope = FullScope)
    {
        var query = AuthorizeQuery(scope: scope);
        var authorized = await AuthorizeForCodeAsync(query);
        var (status, body, _) = await ExchangeCodeAsync(authorized["code"]);
        Assert.Equal(HttpStatusCode.OK, status);

        return body;
    }

    public async Task<(HttpStatusCode Status, JsonElement Body)> UserInfoAsync(string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new("Bearer", token);
        using var response = await Browser.SendAsync(request);
        var raw = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        return (response.StatusCode, raw.StartsWith('{') ? JsonDocument.Parse(raw).RootElement.Clone() : default);
    }

    public static Dictionary<string, string> Parameters(Uri location) =>
        QueryHelpers.ParseQuery(location.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());

    public static JsonElement Payload(string jwt)
    {
        var part = jwt.Split('.')[1];

        return JsonDocument.Parse(Base64UrlTextEncoder.Decode(part)).RootElement.Clone();
    }

    public async ValueTask DisposeAsync()
    {
        Browser.Dispose();
        await Host.DisposeAsync();
    }
}
