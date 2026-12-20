using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Identity.Application.Accounts;
using Identity.Domain.Accounts;
using Identity.Domain.Mfa;
using Identity.Infrastructure.Accounts;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class SessionTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private const string WrongSecret = "Outra-Frase-Bem-Diferente";

    [Fact]
    public async Task SignIn_WithTheRightSecret_SetsTheHostCookieAndExposesOnlyTheAccount()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("entry@example.com");
        using var browser = host.CreateBrowser();
        var extra = new
        {
            email = "entry@example.com",
            senha = RegistrationHost.Secret,
            administrador = true,
            accountId = Guid.NewGuid(),
            sessionId = "chosen",
            lockout = false
        };

        using var response = await browser.SendAsync(
            HttpMethod.Post, Browser.SessionPath, extra, await browser.AntiforgeryAsync());
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie")).ToLowerInvariant();
        using var current = await browser.SendAsync(HttpMethod.Get, Browser.SessionPath);
        using var body = JsonDocument.Parse(
            await current.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.StartsWith("__host-sessao=", cookie, StringComparison.Ordinal);
        Assert.Contains("; path=/", cookie, StringComparison.Ordinal);
        Assert.Contains("; secure", cookie, StringComparison.Ordinal);
        Assert.Contains("; httponly", cookie, StringComparison.Ordinal);
        Assert.Contains("; samesite=lax", cookie, StringComparison.Ordinal);
        Assert.DoesNotContain("domain=", cookie, StringComparison.Ordinal);
        Assert.DoesNotContain("expires=", cookie, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, current.StatusCode);
        Assert.True(current.Headers.CacheControl?.NoStore);
        Assert.Equal(["administrador", "email"], body.RootElement.EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal("entry@example.com", body.RootElement.GetProperty("email").GetString());
        Assert.False(body.RootElement.GetProperty("administrador").GetBoolean());
    }

    [Fact]
    public async Task Antiforgery_CookieIsHostOnlyAndStrict()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        using var browser = host.CreateBrowser();

        using var response = await browser.SendAsync(HttpMethod.Get, Browser.AntiforgeryPath);
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie")).ToLowerInvariant();

        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.StartsWith("__host-antiforgery=", cookie, StringComparison.Ordinal);
        Assert.Contains("; path=/", cookie, StringComparison.Ordinal);
        Assert.Contains("; secure", cookie, StringComparison.Ordinal);
        Assert.Contains("; httponly", cookie, StringComparison.Ordinal);
        Assert.Contains("; samesite=strict", cookie, StringComparison.Ordinal);
        Assert.DoesNotContain("domain=", cookie, StringComparison.Ordinal);
    }

    [Fact]
    public async Task SignIn_EveryRefusal_LooksTheSameAndComputesOneHash()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);

        foreach (var email in new[] { "wrong@example.com", "pending@example.com", "disabled@example.com", "locked@example.com" })
        {
            await host.CreateAccountAsync(email);
        }

        await SetStatusAsync("pending@example.com", AccountStatus.Pending);
        await SetStatusAsync("disabled@example.com", AccountStatus.Disabled);
        using var browser = host.CreateBrowser();

        for (var failure = 0; failure < LockoutPolicy.MaximumFailures; failure++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await browser.TrySignInAsync("locked@example.com", WrongSecret));
        }

        var attempts = new (string Email, string Secret)[]
        {
            ("wrong@example.com", WrongSecret),
            ("nobody@example.com", RegistrationHost.Secret),
            ("without-at-sign", RegistrationHost.Secret),
            ("pending@example.com", RegistrationHost.Secret),
            ("disabled@example.com", RegistrationHost.Secret),
            ("locked@example.com", WrongSecret),
            ("locked@example.com", RegistrationHost.Secret)
        };
        var fingerprints = new List<string>();

        foreach (var (email, secret) in attempts)
        {
            var antiforgery = await browser.AntiforgeryAsync();
            var before = host.Hasher.Verifications + host.Hasher.Hashes;
            using var response = await browser.SendAsync(
                HttpMethod.Post, Browser.SessionPath, new { email, senha = secret }, antiforgery);
            Assert.Equal(1, host.Hasher.Verifications + host.Hasher.Hashes - before);
            Assert.False(response.Headers.Contains("Set-Cookie"));
            fingerprints.Add(await RegistrationHost.FingerprintAsync(response));
        }

        Assert.StartsWith("401", Assert.Single(fingerprints.Distinct()), StringComparison.Ordinal);
        Assert.Contains("credenciais_invalidas", fingerprints[0], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("long")]
    public async Task SignIn_WithAnUnusableSecret_IsRefusedWithoutHashingOrCounting(string? kind)
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        var email = $"unusable-{kind?.Length ?? 9}@example.com";
        await host.CreateAccountAsync(email);
        using var browser = host.CreateBrowser();

        using var response = await browser.SignInAsync(email, kind == "long" ? new string('a', 513) : kind);

        Assert.Equal(["credenciais_invalidas"], await RegistrationHost.CodesAsync(response));
        Assert.Equal(0, host.Hasher.Verifications);
        Assert.Equal(0, (await AccountAsync(email)).AccessFailedCount);
    }

    [Fact]
    public async Task Lockout_FifthFailureBlocksForFifteenMinutesAndSuccessResetsTheCount()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("lock@example.com");
        using var browser = host.CreateBrowser();

        await FailAsync(browser, "lock@example.com", 4);
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync("lock@example.com"));
        Assert.Equal(0, (await AccountAsync("lock@example.com")).AccessFailedCount);
        browser.Cookies.Clear();

        await FailAsync(browser, "lock@example.com", 5);
        Assert.NotNull((await AccountAsync("lock@example.com")).LockoutEnd);
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.TrySignInAsync("lock@example.com"));

        host.Clock.Advance(TimeSpan.FromMinutes(14));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.TrySignInAsync("lock@example.com"));

        host.Clock.Advance(TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1));
        await FailAsync(browser, "lock@example.com", 1);
        var afterExpiry = await AccountAsync("lock@example.com");
        Assert.Equal(1, afterExpiry.AccessFailedCount);
        Assert.Null(afterExpiry.LockoutEnd);
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync("lock@example.com"));
    }

    [Fact]
    public async Task Lockout_ParallelFailures_NeverCountBeyondTheLimit()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, new()
        {
            ["Hashing:MaximumConcurrency"] = "8",
            ["Hashing:QueueLimit"] = "40",
            ["Hashing:MaximumWaitMilliseconds"] = "10000"
        });
        await host.CreateAccountAsync("parallel@example.com");
        var browsers = Enumerable.Range(0, 20).Select(_ => host.CreateBrowser()).ToArray();

        var statuses = await Task.WhenAll(browsers.Select(b => b.TrySignInAsync("parallel@example.com", WrongSecret)));
        var account = await AccountAsync("parallel@example.com");

        Assert.All(statuses, status => Assert.Equal(HttpStatusCode.Unauthorized, status));
        Assert.Equal(LockoutPolicy.MaximumFailures, account.AccessFailedCount);
        Assert.NotNull(account.LockoutEnd);
        Array.ForEach(browsers, browser => browser.Dispose());
    }

    [Fact]
    public async Task SignIn_WithTheHashingGateFull_ReturnsUnavailableWithoutCounting()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, new()
        {
            ["Hashing:MaximumConcurrency"] = "1",
            ["Hashing:QueueLimit"] = "0"
        });
        await host.CreateAccountAsync("full@example.com");
        using var browser = host.CreateBrowser();
        var gate = host.Services.GetRequiredService<IPasswordHashingGate>();

        using (await gate.TryEnterAsync(TestContext.Current.CancellationToken))
        {
            using var known = await browser.SignInAsync("full@example.com", WrongSecret);
            using var unknown = await browser.SignInAsync("ghost@example.com", WrongSecret);

            Assert.Equal(HttpStatusCode.ServiceUnavailable, known.StatusCode);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, unknown.StatusCode);
            Assert.Equal(["servico_ocupado"], await RegistrationHost.CodesAsync(known));
        }

        Assert.Equal(0, (await AccountAsync("full@example.com")).AccessFailedCount);
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync("full@example.com"));
    }

    [Fact]
    public async Task Session_ExpiresAfterOneIdleHourAndClearsTheCookie()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("idle@example.com");
        using var browser = host.CreateBrowser();
        await browser.TrySignInAsync("idle@example.com");

        host.Clock.Advance(TimeSpan.FromMinutes(59));
        Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());
        host.Clock.Advance(TimeSpan.FromMinutes(61));
        using var expired = await browser.SendAsync(HttpMethod.Get, Browser.SessionPath);

        Assert.Equal(HttpStatusCode.Unauthorized, expired.StatusCode);
        Assert.True(expired.Headers.CacheControl?.NoStore);
        Assert.DoesNotContain(Browser.SessionCookie, browser.Cookies.Keys);
    }

    [Fact]
    public async Task Session_InConstantUse_StillEndsAfterTwentyFourHours()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("daily@example.com");
        using var browser = host.CreateBrowser();
        await browser.TrySignInAsync("daily@example.com");

        for (var step = 0; step < 47; step++)
        {
            host.Clock.Advance(TimeSpan.FromMinutes(30));
            Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());
        }

        host.Clock.Advance(TimeSpan.FromMinutes(30) + TimeSpan.FromSeconds(1));

        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
    }

    [Fact]
    public async Task SignOut_InvalidatesACopiedCookieAndKeepsOtherSessions()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("leave@example.com");
        using var browser = host.CreateBrowser();
        using var other = host.CreateBrowser();
        using var thief = host.CreateBrowser();
        await browser.TrySignInAsync("leave@example.com");
        await other.TrySignInAsync("leave@example.com");
        thief.Cookies[Browser.SessionCookie] = browser.Cookies[Browser.SessionCookie];

        Assert.Equal(HttpStatusCode.NoContent, await browser.SignOutAsync());

        Assert.DoesNotContain(Browser.SessionCookie, browser.Cookies.Keys);
        Assert.Equal(HttpStatusCode.Unauthorized, await thief.SessionStatusAsync());
        Assert.Equal(HttpStatusCode.OK, await other.SessionStatusAsync());
    }

    [Fact]
    public async Task Session_MissingTamperedOrDeleted_IsRefusedWithoutRedirect()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("refused@example.com");
        using var anonymous = host.CreateBrowser();
        using var tampered = host.CreateBrowser();
        using var deleted = host.CreateBrowser();
        await deleted.TrySignInAsync("refused@example.com");
        var ticket = deleted.Cookies[Browser.SessionCookie];
        tampered.Cookies[Browser.SessionCookie] = ticket[..^8] + (ticket[^8] == 'A' ? "BBBBBBBB" : "AAAAAAAA");

        await using (var context = database.CreateAdministrativeContext())
        {
            await context.Sessions.ExecuteDeleteAsync(TestContext.Current.CancellationToken);
        }

        foreach (var browser in new[] { anonymous, tampered, deleted })
        {
            using var response = await browser.SendAsync(
                HttpMethod.Get, $"{Browser.SessionPath}?returnUrl=https://evil.example");

            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            Assert.Null(response.Headers.Location);
        }

        Assert.DoesNotContain(Browser.SessionCookie, deleted.Cookies.Keys);
    }

    [Fact]
    public async Task Session_OfADisabledAccount_IsRefused()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("open-disabled@example.com");
        using var browser = host.CreateBrowser();
        await browser.TrySignInAsync("open-disabled@example.com");

        await SetStatusAsync("open-disabled@example.com", AccountStatus.Disabled);

        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
    }

    [Fact]
    public async Task Lockout_FromAnotherBrowser_KeepsTheOpenSessionAndRefusesNewSignIns()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("kept@example.com");
        using var owner = host.CreateBrowser();
        using var stranger = host.CreateBrowser();
        using var copy = host.CreateBrowser();
        await owner.TrySignInAsync("kept@example.com");
        using var unlocked = await owner.SendAsync(HttpMethod.Get, Browser.SessionPath);
        var expected = await RegistrationHost.FingerprintAsync(unlocked);

        await FailAsync(stranger, "kept@example.com", LockoutPolicy.MaximumFailures);
        using var locked = await owner.SendAsync(HttpMethod.Get, Browser.SessionPath);
        using var signIn = await stranger.SignInAsync("kept@example.com");

        Assert.NotNull((await AccountAsync("kept@example.com")).LockoutEnd);
        Assert.Equal(HttpStatusCode.OK, locked.StatusCode);
        Assert.True(expected == await RegistrationHost.FingerprintAsync(locked));
        Assert.Equal(HttpStatusCode.Unauthorized, signIn.StatusCode);
        Assert.Equal(["credenciais_invalidas"], await RegistrationHost.CodesAsync(signIn));
        copy.Cookies[Browser.SessionCookie] = owner.Cookies[Browser.SessionCookie];
        Assert.Equal(HttpStatusCode.NoContent, await owner.SignOutAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, await copy.SessionStatusAsync());
    }

    [Fact]
    public async Task Session_OfALockedAccount_StillExpiresWhenIdleAndAfterTwentyFourHours()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("aging@example.com");
        using var idle = host.CreateBrowser();
        using var busy = host.CreateBrowser();
        await idle.TrySignInAsync("aging@example.com");
        await busy.TrySignInAsync("aging@example.com");
        await LockAsync("aging@example.com", host.Clock.GetUtcNow().AddDays(3));

        for (var step = 0; step < 47; step++)
        {
            host.Clock.Advance(TimeSpan.FromMinutes(30));
            Assert.Equal(HttpStatusCode.OK, await busy.SessionStatusAsync());

            if (step == 2)
            {
                Assert.Equal(HttpStatusCode.Unauthorized, await idle.SessionStatusAsync());
            }
        }

        host.Clock.Advance(TimeSpan.FromMinutes(30) + TimeSpan.FromSeconds(1));

        Assert.Equal(HttpStatusCode.Unauthorized, await busy.SessionStatusAsync());
    }

    [Theory]
    [InlineData("ended")]
    [InlineData("idle")]
    [InlineData("expired")]
    [InlineData("disabled")]
    [InlineData("forged")]
    public async Task Session_UnusableCookieOfALockedAccount_IsRefusedWithoutBeingRenewed(string kind)
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        var email = $"unusable-session-{kind}@example.com";
        await host.CreateAccountAsync(email);
        using var browser = host.CreateBrowser();
        using var other = host.CreateBrowser();
        await browser.TrySignInAsync(email);
        await other.TrySignInAsync(email);
        var cookie = browser.Cookies[Browser.SessionCookie];
        await LockAsync(email, host.Clock.GetUtcNow().AddMinutes(15));
        var account = await AccountAsync(email);
        var past = host.Clock.GetUtcNow().AddMinutes(-61);

        await using (var context = database.CreateAdministrativeContext())
        {
            switch (kind)
            {
                case "ended":
                    Assert.Equal(HttpStatusCode.NoContent, await browser.SignOutAsync());
                    break;
                case "idle":
                    await context.Sessions.Where(s => s.AccountId == account.Id).ExecuteUpdateAsync(
                        setters => setters.SetProperty(s => s.LastUsedAt, past), TestContext.Current.CancellationToken);
                    break;
                case "expired":
                    await context.Sessions.Where(s => s.AccountId == account.Id).ExecuteUpdateAsync(
                        setters => setters.SetProperty(s => s.ExpiresAt, past), TestContext.Current.CancellationToken);
                    break;
                case "disabled":
                    await SetStatusAsync(email, AccountStatus.Disabled);
                    break;
                default:
                    cookie = Convert.ToHexString(RandomNumberGenerator.GetBytes(64));
                    break;
            }
        }

        var before = await LastUsesAsync(account.Id);
        browser.Cookies[Browser.SessionCookie] = cookie;

        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
        Assert.Equal(before, await LastUsesAsync(account.Id));
    }

    [Fact]
    public async Task SignIn_NeverKeepsTheSessionThatCameWithTheRequest()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("planted@example.com");
        await host.CreateAccountAsync("victim@example.com");
        using var attacker = host.CreateBrowser();
        using var victim = host.CreateBrowser();
        await attacker.TrySignInAsync("planted@example.com");
        var planted = attacker.Cookies[Browser.SessionCookie];
        victim.Cookies[Browser.SessionCookie] = planted;

        Assert.Equal(HttpStatusCode.NoContent, await victim.TrySignInAsync("victim@example.com"));

        Assert.NotEqual(planted, victim.Cookies[Browser.SessionCookie]);
        Assert.Equal(HttpStatusCode.Unauthorized, await attacker.SessionStatusAsync());
        await using var context = database.CreateAdministrativeContext();
        var account = await AccountAsync("victim@example.com");
        var session = await context.Sessions.SingleAsync(
            s => s.AccountId == account.Id, TestContext.Current.CancellationToken);
        Assert.Equal(32, session.TokenHash.Length);
        Assert.Equal(session.CreatedAt.AddHours(24), session.ExpiresAt);
    }

    [Fact]
    public async Task Antiforgery_MissingStaleOrForeignToken_IsRefused()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("forged@example.com");
        using var browser = host.CreateBrowser();
        using var other = host.CreateBrowser();
        var credentials = new { email = "forged@example.com", senha = RegistrationHost.Secret };
        var beforeSignIn = await browser.AntiforgeryAsync();

        using var withoutToken = await browser.SendAsync(HttpMethod.Post, Browser.SessionPath, credentials);
        Assert.Equal(["antifalsificacao_invalida"], await RegistrationHost.CodesAsync(withoutToken));
        Assert.True(withoutToken.Headers.CacheControl?.NoStore);
        Assert.Equal(0, host.Hasher.Verifications);

        using var signedIn = await browser.SendAsync(HttpMethod.Post, Browser.SessionPath, credentials, beforeSignIn);
        Assert.Equal(HttpStatusCode.NoContent, signedIn.StatusCode);
        await other.TrySignInAsync("forged@example.com");
        var foreign = await other.AntiforgeryAsync();

        foreach (var token in new[] { null, beforeSignIn, foreign })
        {
            using var signOut = await browser.SendAsync(HttpMethod.Delete, Browser.SessionPath, antiforgery: token);
            using var signIn = await browser.SendAsync(HttpMethod.Post, Browser.SessionPath, credentials, token);

            Assert.Equal(HttpStatusCode.BadRequest, signOut.StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, signIn.StatusCode);
        }

        Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());
    }

    [Theory]
    [InlineData(Browser.SessionPath, "POST")]
    [InlineData(Browser.SessionPath, "DELETE")]
    [InlineData(Browser.AntiforgeryPath, "GET")]
    public async Task Preflight_FromAnotherOrigin_GrantsNothing(string path, string method)
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        using var browser = host.CreateBrowser();
        using var preflight = new HttpRequestMessage(HttpMethod.Options, path);
        preflight.Headers.Add("Origin", "https://evil.example");
        preflight.Headers.Add("Access-Control-Request-Method", method);

        using var response = await browser.SendAsync(preflight);

        Assert.DoesNotContain(response.Headers, header => header.Key.StartsWith("Access-Control", StringComparison.Ordinal));
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task Administrator_ComesFromTheMembershipOnEveryRequest()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("boss@example.com");
        using var browser = host.CreateBrowser();
        await browser.TrySignInAsync("boss@example.com");
        var cookie = browser.Cookies[Browser.SessionCookie];
        var account = await AccountAsync("boss@example.com");

        await using (var context = database.CreateAdministrativeContext())
        {
            await context.Memberships.Where(m => m.AccountId == account.Id).ExecuteUpdateAsync(
                setters => setters.SetProperty(m => m.IsAdministrator, true), TestContext.Current.CancellationToken);
        }

        using (var refused = await browser.SendAsync(HttpMethod.Get, Browser.SessionPath))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        await using (var context = database.CreateAdministrativeContext())
        {
            await context.Sessions.Where(s => s.AccountId == account.Id).ExecuteUpdateAsync(
                setters => setters.SetProperty(
                    s => s.Methods, AuthenticationMethods.PasswordProof | AuthenticationMethods.Totp),
                TestContext.Current.CancellationToken);
        }

        browser.Cookies[Browser.SessionCookie] = cookie;
        using var response = await browser.SendAsync(HttpMethod.Get, Browser.SessionPath);

        Assert.Contains(
            "\"administrador\":true",
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Session_SurvivesARestartWithTheSameKeys()
    {
        var keys = Path.Combine(Path.GetTempPath(), $"auth-tests-{Guid.NewGuid():N}");
        var settings = new Dictionary<string, string> { ["DataProtection:KeysPath"] = keys };
        string cookie;

        await using (var first = new RegistrationHost(database.ApplicationConnectionString, settings))
        {
            await first.CreateAccountAsync("restart@example.com");
            using var browser = first.CreateBrowser();
            await browser.TrySignInAsync("restart@example.com");
            cookie = browser.Cookies[Browser.SessionCookie];
        }

        await using (var second = new RegistrationHost(database.ApplicationConnectionString, settings))
        {
            using var browser = second.CreateBrowser();
            browser.Cookies[Browser.SessionCookie] = cookie;

            Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());
        }

        var files = Directory.GetFiles(keys, "key-*.xml");
        Assert.NotEmpty(files);

        if (OperatingSystem.IsWindows())
        {
            Assert.All(files, file => Assert.Contains("Dpapi", File.ReadAllText(file), StringComparison.Ordinal));
        }

        Directory.Delete(keys, recursive: true);
    }

    [Theory]
    [InlineData("relative-keys")]
    [InlineData("inside")]
    public void Startup_WithKeysInsideTheRepositoryOrRelative_Fails(string kind)
    {
        var value = kind == "inside"
            ? Path.Combine(Identity.UnitTests.Repository.Root, "data-protection-keys")
            : kind;

        var exception = Assert.ThrowsAny<Exception>(() => new RegistrationHost(
            database.ApplicationConnectionString, new() { ["DataProtection:KeysPath"] = value }));

        Assert.Contains("DataProtection:KeysPath", exception.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(value, exception.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Routes_OnlyTheListedOnesAreAnonymous()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        var routes = host.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Select(endpoint => (
                Name: $"{string.Join(",", endpoint.Metadata.GetMetadata<HttpMethodMetadata>()?.HttpMethods ?? [])} {endpoint.RoutePattern.RawText}".Trim(),
                Anonymous: endpoint.Metadata.GetMetadata<IAllowAnonymous>() is not null))
            .ToArray();

        Assert.Equal(
            [
                "/health/live",
                "/health/ready",
                "DELETE /api/v1/mfa/pendente",
                "GET /api/v1/mfa/pendente",
                "GET /api/v1/sessao/antiforgery",
                "GET,POST /connect/authorize",
                "GET,POST /connect/endsession",
                "POST /api/v1/autorizacao/decisao",
                "POST /api/v1/contas/confirmacao",
                "POST /api/v1/contas/recuperacao",
                "POST /api/v1/contas/redefinicao",
                "POST /api/v1/contas/registro",
                "POST /api/v1/mfa/cadastro/passkey",
                "POST /api/v1/mfa/cadastro/passkey/opcoes",
                "POST /api/v1/mfa/cadastro/totp",
                "POST /api/v1/mfa/cadastro/totp/confirmacao",
                "POST /api/v1/mfa/pendente/codigo-recuperacao",
                "POST /api/v1/mfa/pendente/passkey",
                "POST /api/v1/mfa/pendente/passkey/opcoes",
                "POST /api/v1/mfa/pendente/recuperacao-operacional",
                "POST /api/v1/mfa/pendente/totp",
                "POST /api/v1/sessao",
                "POST /connect/introspect",
                "POST /connect/revoke",
                "POST /connect/token"
            ],
            routes.Where(route => route.Anonymous).Select(route => route.Name).Order(StringComparer.Ordinal));
        Assert.Equal(
            [
                "DELETE /api/v1/mfa/passkeys/{id}",
                "DELETE /api/v1/mfa/totp",
                "DELETE /api/v1/sessao",
                "GET /api/v1/mfa",
                "GET /api/v1/sessao",
                "GET,POST /connect/userinfo",
                "POST /api/v1/mfa/codigos-recuperacao",
                "POST /api/v1/mfa/reautenticacao",
                "POST /api/v1/mfa/reautenticacao/passkey/opcoes"
            ],
            routes.Where(route => !route.Anonymous).Select(route => route.Name).Order(StringComparer.Ordinal));
    }

    [Theory]
    [InlineData("GET", Browser.AntiforgeryPath)]
    [InlineData("POST", Browser.SessionPath)]
    [InlineData("POST", "/api/v1/contas/recuperacao")]
    [InlineData("POST", "/api/v1/contas/redefinicao")]
    public async Task NewAnonymousRoutes_OverTheAddressLimit_ReturnTooManyRequests(string method, string path)
    {
        await using var host = new RegistrationHost(
            database.ApplicationConnectionString, new() { ["RateLimits:RequestsPerMinutePerAddress"] = "2" });
        using var browser = host.CreateBrowser();

        for (var attempt = 0; attempt < 2; attempt++)
        {
            using var allowed = await browser.SendAsync(new HttpMethod(method), path);
            Assert.NotEqual(HttpStatusCode.TooManyRequests, allowed.StatusCode);
        }

        using var refused = await browser.SendAsync(new HttpMethod(method), path);

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.True(refused.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task SignIn_RefusesLargeDeepOrNonJsonBodies()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        using var browser = host.CreateBrowser();
        var antiforgery = await browser.AntiforgeryAsync();
        var cases = new (string Body, string Type, HttpStatusCode Status)[]
        {
            ($$"""{"email":"{{new string('a', 4096 - 11)}}"}""", "application/json", HttpStatusCode.RequestEntityTooLarge),
            ("""{"email":"a@example.com"}""", "text/plain", HttpStatusCode.UnsupportedMediaType),
            ($$"""{"x":{{new string('[', 8)}}{{new string(']', 8)}}}""", "application/json", HttpStatusCode.BadRequest)
        };

        foreach (var (body, type, status) in cases)
        {
            using var response = await browser.SendAsync(
                HttpMethod.Post, Browser.SessionPath, new StringContent(body, Encoding.UTF8, type), antiforgery);

            Assert.Equal(status, response.StatusCode);
            Assert.True(response.Headers.CacheControl?.NoStore);
        }

        Assert.Equal(0, host.Hasher.Verifications);
    }

    [Fact]
    public async Task SessionCheckWhileTheAccountIsBeingChanged_WaitsWithoutDeadlock()
    {
        var cancellation = TestContext.Current.CancellationToken;
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        var email = $"waiting-{Guid.NewGuid():N}@example.com";
        await host.CreateAccountAsync(email);
        using var browser = host.CreateBrowser();
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync(email));
        var account = await AccountAsync(email);
        await using var context = database.CreateAdministrativeContext();
        await using var transaction = await context.Database.BeginTransactionAsync(cancellation);
        await context.Users
            .Where(user => user.Id == account.Id)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(user => user.ConcurrencyStamp, Guid.NewGuid().ToString()),
                cancellation);

        var request = browser.SessionStatusAsync();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));

        while (await context.Database
            .SqlQuery<int>($"SELECT COUNT(*) AS Value FROM sys.dm_exec_requests WHERE blocking_session_id = @@SPID")
            .SingleAsync(limit.Token) == 0)
        {
            await Task.Delay(50, limit.Token);
        }

        await context.Sessions
            .Where(session => session.AccountId == account.Id)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(session => session.LastUsedAt, host.Clock.GetUtcNow()),
                cancellation);
        await transaction.CommitAsync(cancellation);

        Assert.Equal(HttpStatusCode.OK, await request);
    }

    private static async Task FailAsync(Browser browser, string email, int times)
    {
        for (var attempt = 0; attempt < times; attempt++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, await browser.TrySignInAsync(email, WrongSecret));
        }
    }

    private async Task<Account> AccountAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.Users.AsNoTracking()
            .SingleAsync(account => account.Email == email, TestContext.Current.CancellationToken);
    }

    private async Task LockAsync(string email, DateTimeOffset until)
    {
        await using var context = database.CreateAdministrativeContext();
        await context.Users.Where(account => account.Email == email).ExecuteUpdateAsync(
            setters => setters.SetProperty(account => account.LockoutEnd, until),
            TestContext.Current.CancellationToken);
    }

    private async Task<DateTimeOffset[]> LastUsesAsync(Guid accountId)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.Sessions
            .Where(session => session.AccountId == accountId)
            .Select(session => session.LastUsedAt)
            .Order()
            .ToArrayAsync(TestContext.Current.CancellationToken);
    }

    private async Task SetStatusAsync(string email, AccountStatus status)
    {
        await using var context = database.CreateAdministrativeContext();
        await context.Users.Where(account => account.Email == email).ExecuteUpdateAsync(
            setters => setters.SetProperty(account => account.Status, status),
            TestContext.Current.CancellationToken);
    }
}
