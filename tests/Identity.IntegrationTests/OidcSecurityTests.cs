using System.Net;
using System.Text.Json;
using Identity.Api.Commands;
using Identity.Application.Oidc;
using Identity.Domain.Accounts;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class OidcSecurityTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private static readonly string[] RefusedGrantErrors = ["unsupported_grant_type", "unauthorized_client"];

    private static readonly string[] Tables =
    [
        "OpenIddictApplications",
        "OpenIddictAuthorizations",
        "OpenIddictScopes",
        "OpenIddictTokens"
    ];

    [Fact]
    public async Task Authorize_WithoutSession_RedirectsToTheLoginWithAValidatedReturn()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, signIn: false);
        var query = oidc.AuthorizeQuery();

        using var response = await oidc.AuthorizeAsync(query);
        var location = response.Headers.Location!;
        var returned = OidcHarness.Parameters(location)["retorno"];

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal($"{ApiFactory.PublicOrigin}/entrar", location.GetLeftPart(UriPartial.Path));
        Assert.Equal($"/connect/authorize?{query}", returned);
    }

    [Fact]
    public async Task Authorize_PromptNoneWithoutSession_ReturnsLoginRequiredToTheRegisteredAddress()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, signIn: false);
        var query = oidc.AuthorizeQuery(extra: [new("prompt", "none")]);

        using var response = await oidc.AuthorizeAsync(query);
        var returned = OidcHarness.Parameters(response.Headers.Location!);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(OidcHarness.Redirect, response.Headers.Location!.ToString(), StringComparison.Ordinal);
        Assert.Equal("login_required", returned["error"]);
        Assert.Equal("estado-1", returned["state"]);
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("plain")]
    public async Task Authorize_WithoutS256Challenge_IsRefused(string kind)
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var query = kind == "missing"
            ? oidc.AuthorizeQuery(challenge: string.Empty)
            : oidc.AuthorizeQuery(challenge: "abc", method: "plain");

        using var response = await oidc.AuthorizeAsync(query);
        var returned = response.Headers.Location is null ? [] : OidcHarness.Parameters(response.Headers.Location);

        Assert.DoesNotContain("code", returned.Keys);
        Assert.True(response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.BadRequest);
    }

    [Fact]
    public async Task Token_WithAWrongVerifier_IsRefused()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var authorized = await oidc.AuthorizeForCodeAsync();

        var (wrongStatus, wrong, _) = await oidc.ExchangeCodeAsync(authorized["code"], new string('a', 50));
        var (missingStatus, missing, _) = await oidc.ExchangeAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = authorized["code"],
            ["redirect_uri"] = OidcHarness.Redirect
        });

        Assert.Equal(HttpStatusCode.BadRequest, wrongStatus);
        Assert.Equal("invalid_grant", wrong.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, missingStatus);
        Assert.Contains(missing.GetProperty("error").GetString(), RefusedGrantErrors.Append("invalid_grant").Append("invalid_request"));
    }

    [Theory]
    [InlineData("https://app.example/callback/")]
    [InlineData("https://APP.example/callback")]
    [InlineData("https://app.example:8443/callback")]
    [InlineData("https://app.example/callback?x=1")]
    [InlineData("https://app.example/Callback")]
    public async Task Authorize_WithAnotherRedirectAddress_NeverRedirects(string redirect)
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);

        using var response = await oidc.AuthorizeAsync(oidc.AuthorizeQuery(redirect: redirect));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task Authorize_WithAnUnknownClient_NeverRedirects()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, signIn: false);

        using var response = await oidc.AuthorizeAsync(oidc.AuthorizeQuery(clientId: "desconhecido"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Theory]
    [InlineData("token")]
    [InlineData("id_token")]
    [InlineData("code id_token")]
    public async Task Authorize_WithAnImplicitResponseType_IsRefused(string responseType)
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);

        using var response = await oidc.AuthorizeAsync(oidc.AuthorizeQuery(responseType: responseType));
        var returned = response.Headers.Location is null ? [] : OidcHarness.Parameters(response.Headers.Location);

        Assert.DoesNotContain("code", returned.Keys);
        Assert.DoesNotContain("access_token", returned.Keys);
        Assert.DoesNotContain("id_token", returned.Keys);
        Assert.DoesNotContain("token", response.Headers.Location?.Fragment ?? string.Empty, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("request")]
    [InlineData("request_uri")]
    public async Task Authorize_WithRequestObjects_IsRefused(string parameter)
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);

        using var response = await oidc.AuthorizeAsync(
            oidc.AuthorizeQuery(extra: [new(parameter, "https://evil.example/objeto")]));
        var returned = response.Headers.Location is null ? [] : OidcHarness.Parameters(response.Headers.Location);

        Assert.DoesNotContain("code", returned.Keys);
    }

    [Fact]
    public async Task Authorize_WithAScopeOrGrantTheClientDoesNotHave_IsRefused()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, refresh: false);

        using var scope = await oidc.AuthorizeAsync(oidc.AuthorizeQuery(scope: "openid admin"));
        using var offline = await oidc.AuthorizeAsync(oidc.AuthorizeQuery(scope: "openid offline_access"));
        var (status, body, _) = await oidc.ExchangeAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

        Assert.DoesNotContain("code", LocationParameters(scope).Keys);
        Assert.DoesNotContain("code", LocationParameters(offline).Keys);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains(body.GetProperty("error").GetString(), RefusedGrantErrors);
    }

    [Fact]
    public async Task Discovery_WithAForgedHost_KeepsTheConfiguredIssuer()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, signIn: false);
        using var request = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        request.Headers.Host = "127.0.0.1";
        request.Headers.Add("X-Forwarded-Host", "evil.example");
        using var foreign = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        foreign.Headers.Host = "evil.example";

        using var response = await oidc.Browser.SendAsync(request);
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))
            .RootElement;

        using var refused = await oidc.Browser.SendAsync(foreign);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(ApiFactory.Issuer, body.GetProperty("issuer").GetString());
        Assert.DoesNotContain("evil.example", body.ToString(), StringComparison.Ordinal);
        Assert.Equal(["S256"], body.GetProperty("code_challenge_methods_supported").EnumerateArray().Select(m => m.GetString()));
        Assert.True(body.GetProperty("authorization_response_iss_parameter_supported").GetBoolean());
    }

    [Fact]
    public async Task Token_WithAnExpiredAuthorizationCode_IsRefused()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var authorized = await oidc.AuthorizeForCodeAsync();

        oidc.Host.Clock.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var (status, body, _) = await oidc.ExchangeCodeAsync(authorized["code"]);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
    }

    [Fact]
    public async Task AccessToken_LastsTenMinutes_ThenTheUserInfoRefusesIt()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var token = await oidc.LoginAsync();
        var access = token.GetProperty("access_token").GetString()!;

        var (beforeStatus, _) = await oidc.UserInfoAsync(access);
        oidc.Host.Clock.Advance(TimeSpan.FromMinutes(10) + TimeSpan.FromSeconds(1));
        using var request = new HttpRequestMessage(HttpMethod.Get, "/connect/userinfo");
        request.Headers.Authorization = new("Bearer", access);
        using var response = await oidc.Browser.SendAsync(request);

        Assert.InRange(token.GetProperty("expires_in").GetInt32(), 599, 600);
        Assert.Equal(HttpStatusCode.OK, beforeStatus);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.NotEmpty(response.Headers.WwwAuthenticate);
    }

    [Fact]
    public async Task Refresh_RotatesAndReusingAnOldTokenRevokesTheNewOneToo()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var first = await oidc.LoginAsync();
        var firstRefresh = first.GetProperty("refresh_token").GetString()!;

        var (secondStatus, second, _) = await oidc.RefreshAsync(firstRefresh);
        oidc.Host.Clock.Advance(TimeSpan.FromSeconds(1));
        var (reuseStatus, reuse, _) = await oidc.RefreshAsync(firstRefresh);
        var (newerStatus, newer, _) = await oidc.RefreshAsync(second.GetProperty("refresh_token").GetString()!);
        var (accessStatus, _) = await oidc.UserInfoAsync(second.GetProperty("access_token").GetString()!);

        Assert.Equal(HttpStatusCode.OK, secondStatus);
        Assert.NotEqual(firstRefresh, second.GetProperty("refresh_token").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, reuseStatus);
        Assert.Equal("invalid_grant", reuse.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, newerStatus);
        Assert.Equal("invalid_grant", newer.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, accessStatus);
    }

    [Fact]
    public async Task Refresh_ReuseAfterTheCleanupRan_StillRevokesTheChain()
    {
        await using var oidc = await OidcHarness.StartAsync(
            database.ApplicationConnectionString,
            new() { ["Registration:CleanupIntervalMilliseconds"] = "50" });
        var first = await oidc.LoginAsync();
        var firstRefresh = first.GetProperty("refresh_token").GetString()!;
        var (_, second, _) = await oidc.RefreshAsync(firstRefresh);

        oidc.Host.Clock.Advance(TimeSpan.FromDays(3));
        await Task.Delay(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);
        var (reuseStatus, reuse, _) = await oidc.RefreshAsync(firstRefresh);
        var (newerStatus, newer, _) = await oidc.RefreshAsync(second.GetProperty("refresh_token").GetString()!);

        Assert.Equal(HttpStatusCode.BadRequest, reuseStatus);
        Assert.Equal("invalid_grant", reuse.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, newerStatus);
        Assert.Equal("invalid_grant", newer.GetProperty("error").GetString());
        Assert.Contains("Reuso de refresh OIDC detectado", string.Join('\n', oidc.Host.Logs), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Refresh_AfterSevenDaysFromTheLogin_IsRefusedEvenAfterRotations()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var token = await oidc.LoginAsync();

        for (var step = 0; step < 2; step++)
        {
            oidc.Host.Clock.Advance(TimeSpan.FromDays(3));
            var (status, body, _) = await oidc.RefreshAsync(token.GetProperty("refresh_token").GetString()!);
            Assert.Equal(HttpStatusCode.OK, status);
            token = body;
        }

        oidc.Host.Clock.Advance(TimeSpan.FromDays(1) + TimeSpan.FromSeconds(5));
        var (lateStatus, late, _) = await oidc.RefreshAsync(token.GetProperty("refresh_token").GetString()!);

        Assert.Equal(HttpStatusCode.BadRequest, lateStatus);
        Assert.Equal("invalid_grant", late.GetProperty("error").GetString());
    }

    [Theory]
    [InlineData("password")]
    [InlineData("lock")]
    [InlineData("disable")]
    [InlineData("unconfirm")]
    public async Task Refresh_AfterTheAccountChanges_IsRefusedAndRevokesTheAuthorization(string change)
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var token = await oidc.LoginAsync();
        await ChangeAccountAsync(oidc, change);

        var (status, body, _) = await oidc.RefreshAsync(token.GetProperty("refresh_token").GetString()!);
        var (accessStatus, _) = await oidc.UserInfoAsync(token.GetProperty("access_token").GetString()!);

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
        Assert.Equal(HttpStatusCode.Unauthorized, accessStatus);
    }

    [Theory]
    [InlineData("lock")]
    [InlineData("disable")]
    [InlineData("unconfirm")]
    public async Task UserInfo_ForAnIneligibleAccount_IsRefused(string change)
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var token = await oidc.LoginAsync();
        await ChangeAccountAsync(oidc, change);

        var (status, _) = await oidc.UserInfoAsync(token.GetProperty("access_token").GetString()!);

        Assert.Equal(HttpStatusCode.Unauthorized, status);
    }

    [Fact]
    public async Task UserInfo_WithAnIdentityTokenOrNothing_IsRefused()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var token = await oidc.LoginAsync();

        var (identityStatus, _) = await oidc.UserInfoAsync(token.GetProperty("id_token").GetString()!);
        var (refreshStatus, _) = await oidc.UserInfoAsync(token.GetProperty("refresh_token").GetString()!);
        using var anonymous = await oidc.Browser.SendAsync(HttpMethod.Get, "/connect/userinfo");

        Assert.Equal(HttpStatusCode.Unauthorized, identityStatus);
        Assert.Equal(HttpStatusCode.Unauthorized, refreshStatus);
        Assert.Equal(HttpStatusCode.Unauthorized, anonymous.StatusCode);
        Assert.True(anonymous.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Authorize_ForALockedAccountWithASession_IsDenied()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        await ChangeAccountAsync(oidc, "lock");

        using var response = await oidc.AuthorizeAsync(oidc.AuthorizeQuery());
        var returned = OidcHarness.Parameters(response.Headers.Location!);

        Assert.Equal("access_denied", returned["error"]);
        Assert.DoesNotContain("code", returned.Keys);
    }

    [Fact]
    public async Task EndSession_WithoutAHint_DoesNotEndTheSessionOrRedirect()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);

        using var response = await oidc.Browser.SendAsync(
            HttpMethod.Get, $"/connect/endsession?post_logout_redirect_uri={Uri.EscapeDataString(OidcHarness.Logout)}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, await oidc.Browser.SessionStatusAsync());
    }

    [Fact]
    public async Task EndSession_WithAnotherPersonsHint_DoesNotEndTheSession()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var mine = await oidc.LoginAsync();
        using var other = oidc.Host.CreateBrowser();
        await oidc.Host.CreateAccountAsync("outra@example.com");
        Assert.Equal(HttpStatusCode.NoContent, await other.TrySignInAsync("outra@example.com"));
        var theirs = await TokenFor(oidc, other);

        using var response = await oidc.Browser.SendAsync(
            HttpMethod.Get,
            $"/connect/endsession?id_token_hint={theirs.GetProperty("id_token").GetString()}&post_logout_redirect_uri={Uri.EscapeDataString(OidcHarness.Logout)}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, await oidc.Browser.SessionStatusAsync());
        Assert.Equal(HttpStatusCode.OK, (await oidc.UserInfoAsync(mine.GetProperty("access_token").GetString()!)).Status);
    }

    [Fact]
    public async Task EndSession_WithAnUnregisteredAddress_DoesNotRedirect()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var token = await oidc.LoginAsync();

        using var response = await oidc.Browser.SendAsync(
            HttpMethod.Get,
            $"/connect/endsession?id_token_hint={token.GetProperty("id_token").GetString()}&post_logout_redirect_uri={Uri.EscapeDataString("https://evil.example/saiu")}");

        Assert.Null(response.Headers.Location);
        Assert.Equal(HttpStatusCode.OK, await oidc.Browser.SessionStatusAsync());
    }

    [Fact]
    public async Task EndSession_WithTheOwnHint_EndsTheSessionAndRevokesTheClientTokens()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var token = await oidc.LoginAsync();

        using var response = await oidc.Browser.SendAsync(
            HttpMethod.Get,
            $"/connect/endsession?id_token_hint={token.GetProperty("id_token").GetString()}&post_logout_redirect_uri={Uri.EscapeDataString(OidcHarness.Logout)}&state=saiu-1");
        var (refreshStatus, _, _) = await oidc.RefreshAsync(token.GetProperty("refresh_token").GetString()!);
        var (accessStatus, _) = await oidc.UserInfoAsync(token.GetProperty("access_token").GetString()!);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(OidcHarness.Logout, response.Headers.Location!.ToString(), StringComparison.Ordinal);
        Assert.Equal("saiu-1", OidcHarness.Parameters(response.Headers.Location)["state"]);
        Assert.Equal(HttpStatusCode.Unauthorized, await oidc.Browser.SessionStatusAsync());
        Assert.Equal(HttpStatusCode.BadRequest, refreshStatus);
        Assert.Equal(HttpStatusCode.Unauthorized, accessStatus);
    }

    [Fact]
    public async Task Flow_NeverLogsCodesVerifiersTokensSecretsOrEmails()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        var authorized = await oidc.AuthorizeForCodeAsync();
        var (_, body, _) = await oidc.ExchangeCodeAsync(authorized["code"]);
        await oidc.RefreshAsync(body.GetProperty("refresh_token").GetString()!);
        await oidc.RefreshAsync(body.GetProperty("refresh_token").GetString()!);
        await oidc.UserInfoAsync(body.GetProperty("access_token").GetString()!);
        using var registrationOutput = new StringWriter();
        await ClientRegistrationCommand.RegisterAsync(
            oidc.Host.Services,
            new ClientRegistrationRequest("cliente-auditado", "Teste", true, false, [OidcHarness.Redirect], []),
            allowLoopbackHttp: false,
            registrationOutput,
            TestContext.Current.CancellationToken);
        var registeredSecret = registrationOutput.ToString().Split("segredo: ")[1].Split('\n')[0].Trim();
        var later = await oidc.LoginAsync();
        using var endSession = await oidc.Browser.SendAsync(
            HttpMethod.Get,
            $"/connect/endsession?id_token_hint={later.GetProperty("id_token").GetString()}&post_logout_redirect_uri={Uri.EscapeDataString(OidcHarness.Logout)}");

        var logs = string.Join('\n', oidc.Host.Logs);
        var secrets = new[]
        {
            authorized["code"],
            oidc.Verifier,
            oidc.Secret,
            oidc.Email,
            body.GetProperty("access_token").GetString()!,
            body.GetProperty("refresh_token").GetString()!,
            body.GetProperty("id_token").GetString()!,
            registeredSecret
        };

        Assert.Equal(HttpStatusCode.Redirect, endSession.StatusCode);
        Assert.Contains("Tokens OIDC emitidos", logs, StringComparison.Ordinal);
        Assert.Contains("Troca OIDC recusada", logs, StringComparison.Ordinal);
        Assert.Contains($"Reuso de refresh OIDC detectado: cliente {oidc.ClientId}, autorização ", logs, StringComparison.Ordinal);
        Assert.Contains("Cliente OIDC registrado: cliente cliente-auditado, tipo confidencial", logs, StringComparison.Ordinal);
        Assert.Contains("Autorização OIDC revogada: ", logs, StringComparison.Ordinal);
        Assert.All(secrets, secret => Assert.DoesNotContain(secret, logs, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("/connect/authorize?client_id=x")]
    [InlineData("/connect/userinfo")]
    public async Task OidcResponses_AreNotCacheable(string path)
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, signIn: false);

        using var response = await oidc.Browser.SendAsync(HttpMethod.Get, path);

        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Theory]
    [InlineData("GET", "/connect/authorize")]
    [InlineData("POST", "/connect/token")]
    [InlineData("GET", "/connect/endsession")]
    public async Task OidcRoutes_OverTheAddressLimit_ReturnTooManyRequests(string method, string path)
    {
        await using var oidc = await OidcHarness.StartAsync(
            database.ApplicationConnectionString,
            new() { ["RateLimits:RequestsPerMinutePerAddress"] = "2" },
            signIn: false,
            account: false);
        var already = 0;

        for (; already < 2; already++)
        {
            using var allowed = await oidc.Browser.SendAsync(new HttpMethod(method), path);
            Assert.NotEqual(HttpStatusCode.TooManyRequests, allowed.StatusCode);
        }

        using var refused = await oidc.Browser.SendAsync(new HttpMethod(method), path);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.True(refused.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task Token_RefusesOtherContentTypesAndLargeBodies()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, signIn: false);

        using var json = await oidc.Browser.SendAsync(HttpMethod.Post, "/connect/token", new { grant_type = "x" });
        using var large = await oidc.Browser.SendAsync(
            HttpMethod.Post,
            "/connect/token",
            new FormUrlEncodedContent(new Dictionary<string, string> { ["x"] = new string('a', 5000) }));
        using var charset = await oidc.Browser.SendAsync(new HttpRequestMessage(HttpMethod.Post, "/connect/token")
        {
            Content = new StringContent("grant_type=x", System.Text.Encoding.UTF8, "application/x-www-form-urlencoded")
        });

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, json.StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, large.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, charset.StatusCode);
    }

    [Theory]
    [InlineData("Oidc:Issuer")]
    [InlineData("Oidc:SigningCertificate:Path")]
    [InlineData("Oidc:EncryptionCertificate:Path")]
    public void Startup_OutsideDevelopmentWithoutIssuerOrCertificates_Fails(string setting)
    {
        var exception = Assert.ThrowsAny<Exception>(() => new RegistrationHost(
            database.ApplicationConnectionString, new() { [setting] = string.Empty }));

        Assert.Contains(setting, exception.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Oidc:Issuer", "http://id.portal.example")]
    [InlineData("Oidc:Issuer", "https://id.portal.example/?x=1")]
    [InlineData("Oidc:SigningCertificate:Path", "assinatura.pfx")]
    public void Startup_WithAnInvalidIssuerOrRelativeCertificatePath_Fails(string setting, string value)
    {
        var exception = Assert.ThrowsAny<Exception>(() => new RegistrationHost(
            database.ApplicationConnectionString, new() { [setting] = value }));

        Assert.Contains(setting, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task RegistrationCommand_RefusesInsecureAddressesAndRepeatedClients()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString, register: false);
        var failures = new List<string>();

        foreach (var redirect in new[]
        {
            "http://app.example/cb",
            "http://localhost/cb",
            "javascript:alert(1)",
            "https://app.example/cb#frag",
            "https://*.app.example/cb",
            "https://user:pass@app.example/cb",
            "/relativo"
        })
        {
            using var output = new StringWriter();
            var code = await ClientRegistrationCommand.RegisterAsync(
                oidc.Host.Services,
                new ClientRegistrationRequest($"cli-{Guid.NewGuid():N}", "Teste", true, false, [redirect], []),
                allowLoopbackHttp: false,
                output,
                TestContext.Current.CancellationToken);

            if (code != ClientRegistrationCommand.Failure || !output.ToString().Contains("uri_invalida", StringComparison.Ordinal))
            {
                failures.Add(redirect);
            }
        }

        using var first = new StringWriter();
        using var second = new StringWriter();
        var request = new ClientRegistrationRequest("cliente-unico", "Teste", true, false, [OidcHarness.Redirect], []);
        var created = await ClientRegistrationCommand.RegisterAsync(
            oidc.Host.Services, request, false, first, TestContext.Current.CancellationToken);
        var repeated = await ClientRegistrationCommand.RegisterAsync(
            oidc.Host.Services, request, false, second, TestContext.Current.CancellationToken);

        Assert.Empty(failures);
        Assert.Equal(ClientRegistrationCommand.Success, created);
        Assert.Contains("segredo:", first.ToString(), StringComparison.Ordinal);
        Assert.Equal(ClientRegistrationCommand.Failure, repeated);
        Assert.Contains("client_id_existente", second.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("segredo:", second.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task OidcTables_LiveInTheAuthSchemaAndWorkWithTheRestrictedLogin()
    {
        await using var oidc = await OidcHarness.StartAsync(database.ApplicationConnectionString);
        await oidc.LoginAsync();

        await using var connection = new SqlConnection(database.ApplicationConnectionString);
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText =
            "SELECT TABLE_SCHEMA + '.' + TABLE_NAME FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME LIKE 'OpenIddict%'";
        var found = new List<string>();
        await using (var reader = await command.ExecuteReaderAsync(TestContext.Current.CancellationToken))
        {
            while (await reader.ReadAsync(TestContext.Current.CancellationToken))
            {
                found.Add(reader.GetString(0));
            }
        }

        Assert.Equal(Tables.Select(table => $"auth.{table}").Order(), found.Order());
    }

    private static Dictionary<string, string> LocationParameters(HttpResponseMessage response) =>
        response.Headers.Location is null ? [] : OidcHarness.Parameters(response.Headers.Location);

    private static async Task<JsonElement> TokenFor(OidcHarness oidc, Browser browser)
    {
        using var response = await browser.SendAsync(HttpMethod.Get, $"/connect/authorize?{oidc.AuthorizeQuery()}");
        var code = OidcHarness.Parameters(response.Headers.Location!)["code"];
        var (status, body, _) = await oidc.ExchangeCodeAsync(code);
        Assert.Equal(HttpStatusCode.OK, status);

        return body;
    }

    private async Task ChangeAccountAsync(OidcHarness oidc, string change)
    {
        await using var context = database.CreateAdministrativeContext();
        var accounts = context.Users.Where(account => account.Email == oidc.Email);
        var cancellation = TestContext.Current.CancellationToken;

        switch (change)
        {
            case "password":
                await accounts.ExecuteUpdateAsync(
                    setters => setters.SetProperty(account => account.SecurityStamp, Guid.NewGuid().ToString("N")),
                    cancellation);
                break;
            case "lock":
                var until = oidc.Host.Clock.GetUtcNow().AddMinutes(15);
                await accounts.ExecuteUpdateAsync(
                    setters => setters.SetProperty(account => account.LockoutEnd, until),
                    cancellation);
                break;
            case "disable":
                await accounts.ExecuteUpdateAsync(
                    setters => setters.SetProperty(account => account.Status, AccountStatus.Disabled),
                    cancellation);
                break;
            default:
                await accounts.ExecuteUpdateAsync(
                    setters => setters.SetProperty(account => account.EmailConfirmed, false),
                    cancellation);
                break;
        }
    }
}
