using System.Net;
using System.Text;
using System.Text.Json;
using Identity.Application.Oidc;

namespace Identity.IntegrationTests;

public sealed class OidcTokenManagementTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private const string Inactive = "{\"active\":false}";

    [Fact]
    public async Task ClientCredentials_IssuesOnlyShortLivedAccessToken()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id);

        var (status, body, _) = await oidc.ServiceTokenAsync(service);
        var (_, introspected) = await oidc.PostTokenAsync(
            OidcKeyHarness.IntrospectionPath, resource, body.Text("access_token"));

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.False(body.TryGetProperty("refresh_token", out _));
        Assert.False(body.TryGetProperty("id_token", out _));
        Assert.InRange(body.GetProperty("expires_in").GetInt32(), 590, 600);
        var claims = JsonDocument.Parse(introspected).RootElement;
        Assert.True(claims.GetProperty("active").GetBoolean());
        Assert.Equal(service.Id, claims.Text("sub"));
        Assert.Equal(service.Id, claims.Text("client_id"));
        Assert.Equal(OidcKeyHarness.ServiceScope, claims.Text("scope"));
        Assert.Contains(resource.Id, claims.GetProperty("aud").ToString(), StringComparison.Ordinal);
        Assert.Equal(
            ["active", "aud", "client_id", "exp", "iat", "iss", "scope", "sub", "token_type"],
            claims.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal));
        Assert.Equal(HttpStatusCode.Unauthorized, (await oidc.UserInfoAsync(body.Text("access_token"))).Status);
    }

    [Fact]
    public async Task ClientCredentials_WithGuidShapedClientId_IsRefusedByUserInfo()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id, Guid.NewGuid().ToString());

        var (_, body, _) = await oidc.ServiceTokenAsync(service);

        Assert.Equal(HttpStatusCode.Unauthorized, (await oidc.UserInfoAsync(body.Text("access_token"))).Status);
    }

    [Theory]
    [InlineData("openid")]
    [InlineData("email")]
    [InlineData("offline_access")]
    [InlineData("outro.escopo")]
    [InlineData("")]
    public async Task ClientCredentials_RefusesScopesOutsideTheRegistration(string scope)
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id);

        var (status, body, _) = await oidc.ServiceTokenAsync(service, scope);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.False(body.TryGetProperty("access_token", out _));
    }

    [Fact]
    public async Task ClientCredentials_RefusesWrongSecretAndClientsWithoutTheGrant()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id);

        var (wrongStatus, wrong, _) = await oidc.ServiceTokenAsync((service.Id, "segredo-errado"));
        var (interactiveStatus, _, _) = await oidc.ServiceTokenAsync((oidc.ClientId, oidc.Secret));

        Assert.Equal(HttpStatusCode.Unauthorized, wrongStatus);
        Assert.Equal("invalid_client", wrong.Text("error"));
        Assert.Equal(HttpStatusCode.BadRequest, interactiveStatus);
    }

    [Fact]
    public async Task Introspection_OfPersonToken_IdentifiesThePersonOnlyToItsResource()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var other = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        var tokens = await oidc.LoginAsAsync(client);

        var (_, raw) = await oidc.PostTokenAsync(
            OidcKeyHarness.IntrospectionPath, resource, tokens.Text("access_token"));
        var (_, refreshed, _) = await oidc.RefreshAsAsync(client, tokens.Text("refresh_token"));

        var claims = JsonDocument.Parse(raw).RootElement;
        Assert.True(claims.GetProperty("active").GetBoolean());
        var (_, userInfo) = await oidc.UserInfoAsync(tokens.Text("access_token"));
        Assert.Equal(userInfo.Text("sub"), claims.Text("sub"));
        Assert.Equal(
            ["active", "aud", "client_id", "exp", "iat", "iss", "scope", "sub", "token_type"],
            claims.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(oidc.Email, raw, StringComparison.Ordinal);
        Assert.True(await oidc.IsActiveAsync(resource, refreshed.Text("access_token")));
        Assert.False(await oidc.IsActiveAsync(other, refreshed.Text("access_token")));
        Assert.Equal(HttpStatusCode.OK, (await oidc.UserInfoAsync(refreshed.Text("access_token"))).Status);
    }

    [Fact]
    public async Task Introspection_AnswersInactiveWithoutDetails()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var other = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        var unbound = await oidc.LoginAsync();
        var tokens = await oidc.LoginAsAsync(client);

        string[] answers =
        [
            (await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, resource, "desconhecido")).Raw,
            (await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, other, tokens.Text("access_token"))).Raw,
            (await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, resource, unbound.Text("access_token"))).Raw,
            (await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, resource, tokens.Text("refresh_token"))).Raw,
            (await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, resource, tokens.Text("id_token"))).Raw
        ];
        oidc.Host.Clock.Advance(TimeSpan.FromMinutes(16));
        var expired = (await oidc.PostTokenAsync(
            OidcKeyHarness.IntrospectionPath, resource, tokens.Text("access_token"))).Raw;

        Assert.All(answers.Append(expired), answer => Assert.Equal(Inactive, Compact(answer)));
    }

    [Fact]
    public async Task Introspection_RequiresAuthenticatedResource()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        var token = (await oidc.LoginAsAsync(client)).Text("access_token");

        var attempts = new[]
        {
            await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, (resource.Id, null), token),
            await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, (resource.Id, "segredo-errado"), token),
            await oidc.PostTokenAsync(OidcKeyHarness.IntrospectionPath, client, token)
        };

        Assert.All(attempts, attempt =>
        {
            Assert.NotEqual(HttpStatusCode.OK, attempt.Status);
            Assert.DoesNotContain("\"active\":true", attempt.Raw, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Revocation_OfRefreshToken_EndsTheWholeAuthorization()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        var tokens = await oidc.LoginAsAsync(client);

        var (status, raw) = await oidc.PostTokenAsync(
            OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));
        var (again, _) = await oidc.PostTokenAsync(
            OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));
        var (refreshStatus, _, _) = await oidc.RefreshAsAsync(client, tokens.Text("refresh_token"));

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Empty(raw);
        Assert.Equal(HttpStatusCode.OK, again);
        Assert.Equal(HttpStatusCode.BadRequest, refreshStatus);
        Assert.False(await oidc.IsActiveAsync(resource, tokens.Text("access_token")));
    }

    [Fact]
    public async Task Revocation_ConcurrentWithRefresh_LeavesNoActiveToken()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        var tokens = await oidc.LoginAsAsync(client);

        var revocation = oidc.PostTokenAsync(OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));
        var exchange = oidc.RefreshAsAsync(client, tokens.Text("refresh_token"));
        var (status, _) = await revocation;
        var (refreshStatus, refreshed, _) = await exchange;

        if (status != HttpStatusCode.OK)
        {
            (status, _) = await oidc.PostTokenAsync(
                OidcKeyHarness.RevocationPath, client, tokens.Text("refresh_token"));
        }

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.False(await oidc.IsActiveAsync(resource, tokens.Text("access_token")));

        if (refreshStatus == HttpStatusCode.OK)
        {
            Assert.False(await oidc.IsActiveAsync(resource, refreshed.Text("access_token")));
            Assert.Equal(
                HttpStatusCode.BadRequest,
                (await oidc.RefreshAsAsync(client, refreshed.Text("refresh_token"))).Status);
        }
    }

    [Fact]
    public async Task Revocation_OfForeignOrUnknownToken_LooksTheSameAndHasNoEffect()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var owner = await oidc.RegisterApplicationAsync(resource.Id);
        var intruder = await oidc.RegisterApplicationAsync(resource.Id);
        var tokens = await oidc.LoginAsAsync(owner);

        var answers = new[]
        {
            await oidc.PostTokenAsync(OidcKeyHarness.RevocationPath, intruder, tokens.Text("refresh_token")),
            await oidc.PostTokenAsync(OidcKeyHarness.RevocationPath, intruder, tokens.Text("access_token")),
            await oidc.PostTokenAsync(OidcKeyHarness.RevocationPath, intruder, "desconhecido")
        };

        Assert.All(answers, answer =>
        {
            Assert.Equal(HttpStatusCode.OK, answer.Status);
            Assert.Empty(answer.Raw);
        });
        Assert.True(await oidc.IsActiveAsync(resource, tokens.Text("access_token")));
        Assert.Equal(HttpStatusCode.OK, (await oidc.RefreshAsAsync(owner, tokens.Text("refresh_token"))).Status);
    }

    [Fact]
    public async Task Revocation_OfOwnAccessToken_DeactivatesOnlyThatToken()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id);
        var (_, first, _) = await oidc.ServiceTokenAsync(service);
        var (_, second, _) = await oidc.ServiceTokenAsync(service);

        var (status, _) = await oidc.PostTokenAsync(
            OidcKeyHarness.RevocationPath, service, first.Text("access_token"));

        Assert.Equal(HttpStatusCode.OK, status);
        Assert.False(await oidc.IsActiveAsync(resource, first.Text("access_token")));
        Assert.True(await oidc.IsActiveAsync(resource, second.Text("access_token")));
    }

    [Fact]
    public async Task Revocation_WithoutClientSecret_IsRefused()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var client = await oidc.RegisterApplicationAsync(resource.Id);
        var tokens = await oidc.LoginAsAsync(client);

        var (status, _) = await oidc.PostTokenAsync(
            OidcKeyHarness.RevocationPath, (client.Id, null), tokens.Text("refresh_token"));

        Assert.NotEqual(HttpStatusCode.OK, status);
        Assert.True(await oidc.IsActiveAsync(resource, tokens.Text("access_token")));
    }

    [Theory]
    [InlineData(OidcKeyHarness.RevocationPath)]
    [InlineData(OidcKeyHarness.IntrospectionPath)]
    public async Task ServiceRoutes_LimitAddressContentTypeAndBody(string path)
    {
        await using var oidc = await OidcHarness.StartAsync(
            database.ApplicationConnectionString,
            new() { ["RateLimits:ServiceRequestsPerMinutePerAddress"] = "3" },
            register: false,
            signIn: false,
            account: false);

        using var json = new StringContent("{}", Encoding.UTF8, "application/json");
        using var typed = new HttpRequestMessage(HttpMethod.Post, path) { Content = json };
        using var wrongType = await oidc.Browser.SendAsync(typed);
        using var large = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = new('a', 5000) })
        };
        using var tooLarge = await oidc.Browser.SendAsync(large);
        var (_, _) = await oidc.PostTokenAsync(path, ("qualquer", null), "x");
        using var over = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { ["token"] = "x" })
        };
        using var limited = await oidc.Browser.SendAsync(over);

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, wrongType.StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, tooLarge.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.True(limited.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Logs_NeverContainTokensOrSecrets()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();
        var service = await oidc.RegisterServiceAsync(resource.Id);
        var (_, body, _) = await oidc.ServiceTokenAsync(service);
        var token = body.Text("access_token");

        await oidc.IsActiveAsync(resource, token);
        await oidc.PostTokenAsync(OidcKeyHarness.RevocationPath, service, token);

        Assert.Contains(oidc.Host.Logs, entry => entry.Contains(service.Id, StringComparison.Ordinal));
        Assert.DoesNotContain(oidc.Host.Logs, entry => entry.Contains(token, StringComparison.Ordinal)
            || entry.Contains(service.Secret, StringComparison.Ordinal)
            || entry.Contains(resource.Secret, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Discovery_AnnouncesRevocationIntrospectionAndClientCredentials()
    {
        await using var oidc = await StartAsync();

        using var response = await oidc.Browser.SendAsync(HttpMethod.Get, "/.well-known/openid-configuration");
        var document = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;

        Assert.EndsWith(OidcKeyHarness.RevocationPath, document.Text("revocation_endpoint"), StringComparison.Ordinal);
        Assert.EndsWith(
            OidcKeyHarness.IntrospectionPath, document.Text("introspection_endpoint"), StringComparison.Ordinal);
        Assert.Contains("client_credentials", document.GetProperty("grant_types_supported").ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Registration_RefusesUnsafeCombinations()
    {
        await using var oidc = await StartAsync();
        var resource = await oidc.RegisterResourceAsync();

        var publicResource = await oidc.RegisterAsync(
            new ClientRegistrationRequest("recurso-publico", "R", false, false, [], [], IsResource: true));
        var personalScope = await oidc.RegisterAsync(new ClientRegistrationRequest(
            "servico-email", "S", true, false, [], [], Audiences: [resource.Id], ServiceScopes: ["email"]));
        var withRedirect = await oidc.RegisterAsync(new ClientRegistrationRequest(
            "servico-web", "S", true, false, [OidcHarness.Redirect], [],
            Audiences: [resource.Id], ServiceScopes: [OidcKeyHarness.ServiceScope]));
        var unknownAudience = await oidc.RegisterAsync(new ClientRegistrationRequest(
            "servico-solto", "S", true, false, [], [],
            Audiences: [oidc.ClientId], ServiceScopes: [OidcKeyHarness.ServiceScope]));

        Assert.Equal(ClientRegistrationStatus.InvalidCombination, publicResource.Status);
        Assert.Equal(ClientRegistrationStatus.InvalidServiceScope, personalScope.Status);
        Assert.Equal(ClientRegistrationStatus.InvalidCombination, withRedirect.Status);
        Assert.Equal(ClientRegistrationStatus.InvalidAudience, unknownAudience.Status);
    }

    private Task<OidcHarness> StartAsync() => OidcHarness.StartAsync(database.ApplicationConnectionString);

    private static string Compact(string json) => JsonSerializer.Serialize(JsonDocument.Parse(json).RootElement);
}
