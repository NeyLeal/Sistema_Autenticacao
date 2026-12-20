using System.Net;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using static Identity.IntegrationTests.MfaHarness;

namespace Identity.IntegrationTests;

public sealed class MfaTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private RegistrationHost Start(Dictionary<string, string>? settings = null) =>
        new(database.ApplicationConnectionString, settings ?? Settings());

    [Fact]
    public async Task Totp_IsStoredEncryptedAndAskedAfterThePassword()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, secret, codes) = await EnrolledAsync(host, owner);
        using var browser = host.CreateBrowser();

        Assert.Equal(10, codes.Distinct().Count());
        Assert.Equal("segundo_fator", await browser.StageAsync(email));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.PostStatusAsync($"{Pending}/totp", new { codigo = NextCode(host, secret) }));
        Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());
        Assert.False(browser.Cookies.ContainsKey(PendingCookie));

        await using var context = database.CreateAdministrativeContext();
        var factors = await context.TotpFactors.AsNoTracking().ToListAsync(TestContext.Current.CancellationToken);
        Assert.All(factors, factor => Assert.DoesNotContain(
            secret, Encoding.ASCII.GetString(factor.Ciphertext), StringComparison.Ordinal));
        Assert.DoesNotContain(host.Logs, entry => entry.Contains(secret, StringComparison.Ordinal)
            || codes.Any(code => entry.Contains(code, StringComparison.Ordinal)));

        using var overview = await browser.SendAsync(HttpMethod.Get, Factors);
        var body = await overview.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("\"codigosRecuperacaoRestantes\":10", body, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, body, StringComparison.Ordinal);
        Assert.True(overview.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task PendingCookie_IsRestrictedToTheSecondStep()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        using var browser = host.CreateBrowser();

        using var response = await browser.SignInAsync(email);
        var cookie = Assert.Single(
            response.Headers.GetValues("Set-Cookie"),
            header => header.StartsWith(PendingCookie, StringComparison.Ordinal));

        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
        using var factors = await browser.SendAsync(HttpMethod.Get, Factors);
        Assert.Equal(HttpStatusCode.Unauthorized, factors.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.PostStatusAsync($"{Enrollment}/totp"));
    }

    [Fact]
    public async Task Totp_WrongAndReusedCodesShareTheLoginLockout()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, secret, _) = await EnrolledAsync(host, owner);
        var used = NextCode(host, secret);
        using var accepted = host.CreateBrowser();
        await accepted.StageAsync(email);
        Assert.Equal(HttpStatusCode.NoContent, await accepted.PostStatusAsync($"{Pending}/totp", new { codigo = used }));

        foreach (var code in new[] { used, "12345", "abcdef", WrongCode(host, secret), WrongCode(host, secret) })
        {
            using var attempt = host.CreateBrowser();
            Assert.Equal("segundo_fator", await attempt.StageAsync(email));
            Assert.Equal(
                HttpStatusCode.Unauthorized,
                await attempt.PostStatusAsync($"{Pending}/totp", new { codigo = code }));
        }

        using var browser = host.CreateBrowser();
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.TrySignInAsync(email));
    }

    [Theory]
    [InlineData($"{Pending}/totp")]
    [InlineData($"{Pending}/codigo-recuperacao")]
    [InlineData($"{Pending}/recuperacao-operacional")]
    [InlineData($"{Enrollment}/totp/confirmacao")]
    public async Task AnonymousRoutes_RefuseForgedAndUnknownCallers(string path)
    {
        await using var host = Start();
        using var browser = host.CreateBrowser();

        using var forged = await browser.SendAsync(HttpMethod.Post, path, new { codigo = "123456" });
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.PostStatusAsync(path, new { codigo = "123456" }));
    }

    [Fact]
    public async Task RecoveryCode_WorksOnceEvenWhenPresentedTwiceAtTheSameTime()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, codes) = await EnrolledAsync(host, owner);
        using var first = host.CreateBrowser();
        using var second = host.CreateBrowser();
        await first.StageAsync(email);
        await second.StageAsync(email);

        var results = await Task.WhenAll(
            first.PostStatusAsync($"{Pending}/codigo-recuperacao", new { codigo = codes[0] }),
            second.PostStatusAsync($"{Pending}/codigo-recuperacao", new { codigo = codes[0] }));

        Assert.Single(results, status => status == HttpStatusCode.NoContent);
        Assert.Single(results, status => status == HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task RecoveryCodes_RegeneratedAfterReauthenticationReplaceTheOldOnes()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, secret, old) = await EnrolledAsync(host, owner);

        Assert.Equal(HttpStatusCode.Forbidden, await owner.PostStatusAsync($"{Factors}/codigos-recuperacao"));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await owner.ReauthenticateAsync("regenerar_codigos", secret: RegistrationHost.Secret));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await owner.ReauthenticateAsync("regenerar_codigos", code: NextCode(host, secret)));
        var fresh = Codes(await owner.PostJsonAsync($"{Factors}/codigos-recuperacao"));
        Assert.Equal(HttpStatusCode.Forbidden, await owner.PostStatusAsync($"{Factors}/codigos-recuperacao"));

        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{Pending}/codigo-recuperacao", new { codigo = old[0] }));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.PostStatusAsync($"{Pending}/codigo-recuperacao", new { codigo = fresh[0] }));
    }

    [Fact]
    public async Task Totp_RemovalNeedsAProofForThatOperationAndRestoresPasswordOnlyLogin()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, secret, _) = await EnrolledAsync(host, owner);

        Assert.Equal(HttpStatusCode.Forbidden, await owner.DeleteStatusAsync($"{Factors}/totp"));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await owner.ReauthenticateAsync("regenerar_codigos", code: NextCode(host, secret)));
        Assert.Equal(HttpStatusCode.Forbidden, await owner.DeleteStatusAsync($"{Factors}/totp"));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await owner.ReauthenticateAsync("remover_totp", code: NextCode(host, secret)));
        Assert.Equal(HttpStatusCode.NoContent, await owner.DeleteStatusAsync($"{Factors}/totp"));

        using var browser = host.CreateBrowser();
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync(email));
    }

    [Fact]
    public async Task Administrator_EnrollsThroughTheRestrictedStepAndKeepsOneFactor()
    {
        await using var host = Start();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await PromoteAsync(database, email);
        using var browser = host.CreateBrowser();

        Assert.Equal("cadastro_obrigatorio", await browser.StageAsync(email));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
        var (secret, codes) = await browser.ConfirmTotpAsync(host);

        Assert.Equal(10, codes.Length);
        Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());
        Assert.False(browser.Cookies.ContainsKey(PendingCookie));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.ReauthenticateAsync("remover_totp", code: NextCode(host, secret)));
        Assert.Equal(HttpStatusCode.Conflict, await browser.DeleteStatusAsync($"{Factors}/totp"));
    }

    [Fact]
    public async Task OperationalRecovery_RevokesEverythingAndAllowsOneNewEnrollment()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, codes) = await EnrolledAsync(host, owner);

        var (exit, authorization) = await RecoverAsync(database, email);

        Assert.Equal(0, exit);
        Assert.Equal(HttpStatusCode.Unauthorized, await owner.SessionStatusAsync());
        using var browser = host.CreateBrowser();
        Assert.Equal("recuperacao", await browser.StageAsync(email));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.PostStatusAsync($"{Enrollment}/totp"));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{Pending}/codigo-recuperacao", new { codigo = codes[0] }));
        var accepted = await browser.PostJsonAsync(
            $"{Pending}/recuperacao-operacional", new { autorizacao = authorization });
        Assert.Equal("cadastro_obrigatorio", accepted.GetProperty("etapa").GetString());
        await browser.ConfirmTotpAsync(host);
        Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());

        using var replay = host.CreateBrowser();
        Assert.Equal("segundo_fator", await replay.StageAsync(email));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await replay.PostStatusAsync($"{Pending}/recuperacao-operacional", new { autorizacao = authorization }));
        Assert.DoesNotContain(host.Logs, entry => entry.Contains(authorization, StringComparison.Ordinal));
    }

    [Fact]
    public async Task OperationalRecovery_AuthorizationExpiresAndUnknownAccountsFail()
    {
        await using var host = Start();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        var (_, authorization) = await RecoverAsync(database, email);
        host.Clock.Advance(TimeSpan.FromMinutes(31));
        using var browser = host.CreateBrowser();

        Assert.Equal("recuperacao", await browser.StageAsync(email));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{Pending}/recuperacao-operacional", new { autorizacao = authorization }));
        Assert.Equal(1, (await RecoverAsync(database, NewEmail())).Exit);
    }

    [Fact]
    public async Task MissingKey_FailsClosed()
    {
        await using var host = Start([]);
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        using var browser = host.CreateBrowser();
        await browser.TrySignInAsync(email);
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, await browser.PostStatusAsync($"{Enrollment}/totp"));
    }

    [Fact]
    public async Task InvalidKey_StopsTheStartup()
    {
        var settings = Settings();
        settings["Mfa:EncryptionKey"] = Convert.ToBase64String(new byte[16]);

        await Assert.ThrowsAnyAsync<Exception>(async () =>
        {
            await using var host = Start(settings);
        });
    }

    [Fact]
    public async Task Passkey_RegistersSignsInAndIsRemoved()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = await RegisterPasskeyAsync(host, owner, authenticator);
        using var browser = host.CreateBrowser();

        Assert.Equal("segundo_fator", await browser.StageAsync(email));
        var options = await browser.PostJsonAsync($"{Pending}/passkey/opcoes");
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.PostStatusAsync($"{Pending}/passkey", new { cerimonia = options.Opening(), credencial = authenticator.SignIn(options) }));
        Assert.Equal(HttpStatusCode.OK, await browser.SessionStatusAsync());

        var proof = await browser.PostJsonAsync($"{Factors}/reautenticacao/passkey/opcoes", new { operacao = "remover_passkey" });
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.PostStatusAsync(
                $"{Factors}/reautenticacao",
                new { operacao = "remover_passkey", cerimonia = proof.Opening(), credencial = authenticator.SignIn(proof) }));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.DeleteStatusAsync($"{Factors}/passkeys/{authenticator.CredentialId}"));
    }

    [Theory]
    [InlineData("origin")]
    [InlineData("signature")]
    [InlineData("verification")]
    [InlineData("challenge")]
    [InlineData("credential")]
    [InlineData("relying-party")]
    [InlineData("user-handle")]
    public async Task Passkey_RefusesInvalidAssertions(string defect)
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var stranger = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        using var other = host.CreateBrowser();
        var email = await RegisterPasskeyAsync(host, owner, authenticator);
        await RegisterPasskeyAsync(host, other, stranger);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        var options = await browser.PostJsonAsync($"{Pending}/passkey/opcoes");

        if (defect == "challenge")
        {
            await browser.PostJsonAsync($"{Pending}/passkey/opcoes");
        }

        var assertion = defect switch
        {
            "origin" => authenticator.SignIn(options, origin: "https://falso.example"),
            "signature" => authenticator.SignIn(options, forged: true),
            "verification" => authenticator.SignIn(options, flags: 0x01),
            "credential" => stranger.SignIn(options),
            "relying-party" => authenticator.SignIn(options, otherRelyingParty: "falso.example"),
            "user-handle" => authenticator.SignIn(
                options, otherUserHandle: Base64UrlTextEncoder.Encode(Guid.NewGuid().ToByteArray())),
            _ => authenticator.SignIn(options)
        };

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{Pending}/passkey", new { cerimonia = options.Opening(), credencial = assertion }));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Passkey_RefusesAReusedCredentialOrAForeignOrigin(bool reused)
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var second = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        await RegisterPasskeyAsync(host, owner, authenticator);
        using var other = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await other.TrySignInAsync(email);
        await other.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        var options = await other.PostJsonAsync($"{Enrollment}/passkey/opcoes");

        var credential = reused
            ? authenticator.Register(options)
            : second.Register(options, "https://falso.example");

        Assert.Equal(
            HttpStatusCode.BadRequest,
            await other.PostStatusAsync($"{Enrollment}/passkey", new { cerimonia = options.Opening(), credencial = credential, nome = "Outra" }));
    }

    private static async Task<string> RegisterPasskeyAsync(
        RegistrationHost host,
        Browser browser,
        SoftwareAuthenticator authenticator)
    {
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync(email));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret));
        var options = await browser.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        var registered = await browser.PostJsonAsync(
            $"{Enrollment}/passkey",
            new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" });
        Assert.Equal(10, Codes(registered).Length);

        return email;
    }
}
