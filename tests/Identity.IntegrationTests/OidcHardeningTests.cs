using System.Net;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using OpenIddict.Server;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace Identity.IntegrationTests;

public sealed class OidcHardeningTests : IAsyncLifetime
{
    private const string MetadataPath = "/.well-known/jwks";

    private readonly DatabaseFixture _database = new();
    private readonly string _masterKey = OidcKeyHarness.NewMasterKey();

    public ValueTask InitializeAsync() => _database.InitializeAsync();

    public ValueTask DisposeAsync() => _database.DisposeAsync();

    [Fact]
    public async Task Revocation_OnOneInstance_IsSeenByAnInstanceThatAlreadyReadTheTokens()
    {
        await using var first = await StartAsync();
        await using var second = await StartAsync(register: false);
        var resource = await first.RegisterResourceAsync();
        var client = await first.RegisterApplicationAsync(resource.Id);
        var service = await first.RegisterServiceAsync(resource.Id);
        await SignInAsync(first);
        var tokens = await first.LoginAsAsync(client);
        var (_, serviceTokens, _) = await first.ServiceTokenAsync(service);
        Assert.True(await second.IsActiveAsync(resource, tokens.Text("access_token")));
        Assert.True(await second.IsActiveAsync(resource, serviceTokens.Text("access_token")));

        await first.PostTokenAsync(OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));
        await first.PostTokenAsync(OidcKeyHarness.RevocationPath, service, serviceTokens.Text("access_token"));

        Assert.False(await second.IsActiveAsync(resource, tokens.Text("access_token")));
        Assert.False(await second.IsActiveAsync(resource, serviceTokens.Text("access_token")));
        Assert.Equal(HttpStatusCode.Unauthorized, (await second.UserInfoAsync(tokens.Text("access_token"))).Status);
        var (status, _, _) = await second.RefreshAsAsync(client, tokens.Text("refresh_token"));
        Assert.Equal(HttpStatusCode.BadRequest, status);
    }

    [Fact]
    public async Task Revocation_FailingMidway_ChangesNothingAndCanBeRepeated()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        await SignInAsync(oidc);
        var tokens = await oidc.LoginAsAsync(client);
        await ExecuteAsync(
            "CREATE TRIGGER auth.FalhaNaRevogacao ON auth.OpenIddictTokens AFTER UPDATE AS THROW 51002, N'falha', 1;");

        var (status, raw) = await oidc.PostTokenAsync(
            OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));

        Assert.NotEqual(HttpStatusCode.OK, status);
        Assert.Contains("temporarily_unavailable", raw, StringComparison.Ordinal);
        Assert.True(await oidc.IsActiveAsync(resource, tokens.Text("access_token")));
        Assert.Contains("Revogação OIDC não concluída", Logs(oidc), StringComparison.Ordinal);

        await ExecuteAsync("DROP TRIGGER auth.FalhaNaRevogacao");
        var (retried, _) = await oidc.PostTokenAsync(
            OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));

        Assert.Equal(HttpStatusCode.OK, retried);
        Assert.False(await oidc.IsActiveAsync(resource, tokens.Text("access_token")));
    }

    [Fact]
    public async Task PublicMetadata_IsLimitedPerAddress()
    {
        await using var oidc = await StartAsync(
            register: false, settings: new() { ["RateLimits:ServiceRequestsPerMinutePerAddress"] = "3" });
        string[] paths = [MetadataPath, "/.well-known/openid-configuration", MetadataPath];

        foreach (var path in paths)
        {
            using var allowed = await oidc.Browser.SendAsync(HttpMethod.Get, path);
            Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
        }

        using var limited = await oidc.Browser.SendAsync(HttpMethod.Get, "/.well-known/oauth-authorization-server");

        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.NotNull(limited.Headers.RetryAfter);
    }

    [Fact]
    public async Task PublicMetadata_RefusesExcessConcurrentRequestsBeforeReachingTheDatabase()
    {
        await using var oidc = await StartAsync(register: false);
        await oidc.KeyIdsAsync();
        await using var context = _database.CreateAdministrativeContext();
        await using var blocker = await context.Database.BeginTransactionAsync(TestContext.Current.CancellationToken);
        await context.Database.ExecuteSqlRawAsync(
            "SELECT COUNT(*) FROM auth.OidcKeys WITH (TABLOCKX, HOLDLOCK)",
            TestContext.Current.CancellationToken);

        var waiting = Enumerable.Range(0, 8).Select(_ => oidc.PublishedKeysAsync()).ToArray();
        await Task.Delay(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);
        var excess = await oidc.PublishedKeysAsync();

        Assert.Equal(HttpStatusCode.ServiceUnavailable, excess.Status);
        Assert.DoesNotContain(waiting, request => request.IsCompleted);

        await blocker.CommitAsync(TestContext.Current.CancellationToken);

        Assert.All(await Task.WhenAll(waiting), result => Assert.Equal(HttpStatusCode.OK, result.Status));
    }

    [Fact]
    public async Task UnavailableKeys_AnswerOnlyOnExistingRoutes()
    {
        await using (var oidc = await StartAsync())
        {
            await oidc.KeyIdsAsync();
        }

        await using var broken = await OidcHarness.StartAsync(
            _database.ApplicationConnectionString,
            OidcKeyHarness.Managed(OidcKeyHarness.NewMasterKey()),
            register: false,
            signIn: false,
            account: false);
        string[] unavailable =
        [
            MetadataPath,
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/connect/authorize",
            "/connect/userinfo",
            "/connect/endsession"
        ];

        foreach (var path in unavailable)
        {
            using var response = await broken.Browser.SendAsync(HttpMethod.Get, path);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        }

        foreach (var path in new[] { "/connect/token", "/connect/revoke", "/connect/introspect" })
        {
            using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "x" });
            using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = content };
            using var response = await broken.Browser.SendAsync(request);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        }

        using var unknown = await broken.Browser.SendAsync(HttpMethod.Get, "/.well-known/inexistente");
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
    }

    [Theory]
    [InlineData("/connect/token")]
    [InlineData("/connect/revoke")]
    [InlineData("/connect/introspect")]
    public async Task FormWithoutDeclaredLength_IsRefused(string path)
    {
        await using var oidc = await StartAsync(register: false);
        using var content = new StreamContent(new UnknownLengthStream("token=x"u8.ToArray()));
        content.Headers.ContentType = new("application/x-www-form-urlencoded");
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = content };

        using var response = await oidc.Browser.SendAsync(request);

        Assert.Equal(HttpStatusCode.LengthRequired, response.StatusCode);
    }

    [Fact]
    public async Task UserInfo_AcceptsPersonTokensIssuedBeforeTheSubjectKind()
    {
        await using var oidc = await StartAsync(services: RemoveSubjectKind);
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id, Guid.NewGuid().ToString());
        await SignInAsync(oidc);

        var tokens = await oidc.LoginAsync();
        var (_, serviceTokens, _) = await oidc.ServiceTokenAsync(service);

        Assert.Equal(HttpStatusCode.OK, (await oidc.UserInfoAsync(tokens.Text("access_token"))).Status);
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await oidc.UserInfoAsync(serviceTokens.Text("access_token"))).Status);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    public async Task IdTokenHint_WithAlgorithmOutsideThePolicy_IsRefused(string algorithm)
    {
        await using var oidc = await StartAsync();
        await SignInAsync(oidc);
        var parts = (await oidc.LoginAsync()).Text("id_token").Split('.');
        var header = Base64UrlTextEncoder.Encode(Encoding.UTF8.GetBytes($"{{\"alg\":\"{algorithm}\",\"typ\":\"JWT\"}}"));
        var signature = algorithm == "none" ? string.Empty : parts[2];

        using var response = await oidc.Browser.SendAsync(
            HttpMethod.Get, $"/connect/endsession?id_token_hint={header}.{parts[1]}.{signature}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Cleanup_RemovesExpiredServiceTokens()
    {
        await using var oidc = await StartAsync(
            settings: new() { ["Registration:CleanupIntervalMilliseconds"] = "50" });
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id);
        await oidc.ServiceTokenAsync(service);
        Assert.True(await CountTokensAsync() > 0);

        oidc.Host.Clock.Advance(TimeSpan.FromDays(9));
        await RegistrationHost.UntilAsync(() => CountTokensAsync().GetAwaiter().GetResult() == 0);
    }

    [Fact]
    public async Task RefusedClientAuthentication_IsAuditedWithoutSecretsOrTokens()
    {
        const string WrongSecret = "segredo-errado-que-nao-pode-aparecer";
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id);
        var (_, issued, _) = await oidc.ServiceTokenAsync(service);
        var token = issued.Text("access_token");

        await oidc.ServiceTokenAsync((service.Id, WrongSecret));
        await oidc.PostTokenAsync(OidcKeyHarness.RevocationPath, (service.Id, null), token);
        await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, (resource.Id, WrongSecret), token);

        var logs = Logs(oidc);
        Assert.Contains($"Troca OIDC recusada: cliente {service.Id}", logs, StringComparison.Ordinal);
        Assert.Contains($"Revogação OIDC: cliente {service.Id}", logs, StringComparison.Ordinal);
        Assert.Contains($"Introspecção OIDC: cliente {resource.Id}", logs, StringComparison.Ordinal);
        Assert.DoesNotContain(WrongSecret, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(service.Secret, logs, StringComparison.Ordinal);
        Assert.DoesNotContain(token, logs, StringComparison.Ordinal);
    }

    private sealed class UnknownLengthStream(byte[] content) : MemoryStream(content)
    {
        public override bool CanSeek => false;
    }

    private static void RemoveSubjectKind(IServiceCollection services) =>
        services.AddOpenIddict().AddServer(server => server.AddEventHandler<ProcessSignInContext>(handler => handler
            .UseInlineHandler(context =>
            {
                context.Principal?.SetClaim("subject_kind", (string?)null);
                return default;
            })
            .SetOrder(int.MinValue + 100_000)));

    private static string Logs(OidcHarness oidc) => string.Join('\n', oidc.Host.Logs);

    private static async Task SignInAsync(OidcHarness oidc) =>
        Assert.Equal(HttpStatusCode.NoContent, await oidc.Browser.TrySignInAsync(oidc.Email));

    private Task<OidcHarness> StartAsync(
        bool register = true,
        Dictionary<string, string>? settings = null,
        Action<IServiceCollection>? services = null)
    {
        var configuration = OidcKeyHarness.Managed(_masterKey);

        foreach (var (key, value) in settings ?? [])
        {
            configuration[key] = value;
        }

        return OidcHarness.StartAsync(
            _database.ApplicationConnectionString,
            configuration,
            register: register,
            signIn: false,
            account: register,
            configureServices: services);
    }

    private async Task ExecuteAsync(string statement)
    {
        await using var context = _database.CreateAdministrativeContext();
        await context.Database.ExecuteSqlRawAsync(statement, TestContext.Current.CancellationToken);
    }

    private async Task<int> CountTokensAsync()
    {
        await using var context = _database.CreateAdministrativeContext();

        return await context.Set<OpenIddictEntityFrameworkCoreToken<Guid>>()
            .CountAsync(TestContext.Current.CancellationToken);
    }
}
