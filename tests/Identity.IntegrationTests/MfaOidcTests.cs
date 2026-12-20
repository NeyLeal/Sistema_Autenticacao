using System.Net;
using System.Text.Json;
using Identity.Api.Commands;
using static Identity.IntegrationTests.MfaHarness;

namespace Identity.IntegrationTests;

public sealed class MfaOidcTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    [Fact]
    public async Task PasswordOnlyLogin_NeverClaimsMultipleFactors()
    {
        await using var harness = await OidcHarness.StartAsync(database.ApplicationConnectionString, Settings());

        var tokens = await harness.LoginAsync();

        Assert.Equal(["pwd"], References(tokens));
    }

    [Fact]
    public async Task SecondFactorLogin_ReportsTheProvenMethodsAndRefreshKeepsThem()
    {
        await using var harness = await OidcHarness.StartAsync(
            database.ApplicationConnectionString, Settings(), signIn: false);
        await EnrolledAsync(harness.Host, harness.Browser, harness.Email);

        var tokens = await harness.LoginAsync();
        var (status, refreshed, _) = await harness.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!);

        Assert.Equal(["pwd", "otp", "mfa"], References(tokens));
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Equal(["pwd", "otp", "mfa"], References(refreshed));
    }

    [Fact]
    public async Task PasswordGrants_StopWorkingWhenTheSecondFactorBecomesMandatory()
    {
        await using var harness = await OidcHarness.StartAsync(database.ApplicationConnectionString, Settings());
        var tokens = await harness.LoginAsync();
        var pending = await harness.AuthorizeForCodeAsync();
        var verifier = harness.Verifier;
        var scenario = await harness.ArrangeAsync();
        var scoped = (await harness.LoginWithScopeAsync(scenario.Client)).GetProperty("access_token").GetString()!;
        Assert.True((await harness.IntrospectAsync(scenario.Resource, scoped)).GetProperty("active").GetBoolean());

        await PromoteAsync(database, harness.Email);

        Assert.False((await harness.IntrospectAsync(scenario.Resource, scoped)).GetProperty("active").GetBoolean());

        Assert.Equal(HttpStatusCode.BadRequest, (await harness.ExchangeCodeAsync(pending["code"], verifier)).Status);
        Assert.Equal(
            HttpStatusCode.BadRequest,
            (await harness.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!)).Status);
        var (userInfo, _) = await harness.UserInfoAsync(tokens.GetProperty("access_token").GetString()!);
        Assert.NotEqual(HttpStatusCode.OK, userInfo);
        using var authorize = await harness.AuthorizeAsync(harness.AuthorizeQuery());
        Assert.DoesNotContain(
            "code=", authorize.Headers.Location?.Query ?? string.Empty, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OperationalRecovery_RevokesCodesRefreshTokensAndIntrospection()
    {
        await using var harness = await OidcHarness.StartAsync(
            database.ApplicationConnectionString, Settings(), signIn: false);
        await EnrolledAsync(harness.Host, harness.Browser, harness.Email);
        var scenario = await harness.ArrangeAsync();
        var scoped = (await harness.LoginWithScopeAsync(scenario.Client)).GetProperty("access_token").GetString()!;
        var tokens = await harness.LoginAsync();
        var pending = await harness.AuthorizeForCodeAsync();
        var verifier = harness.Verifier;
        Assert.True((await harness.IntrospectAsync(scenario.Resource, scoped)).GetProperty("active").GetBoolean());

        Assert.Equal(0, (await RecoverAsync(database, harness.Email)).Exit);

        Assert.Equal(HttpStatusCode.BadRequest, (await harness.ExchangeCodeAsync(pending["code"], verifier)).Status);
        Assert.Equal(
            HttpStatusCode.BadRequest,
            (await harness.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!)).Status);
        var (userInfo, _) = await harness.UserInfoAsync(tokens.GetProperty("access_token").GetString()!);
        Assert.NotEqual(HttpStatusCode.OK, userInfo);
        Assert.False((await harness.IntrospectAsync(scenario.Resource, scoped)).GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task RefusedOperationalRecovery_KeepsGrantsAndOtherAccountsEligible()
    {
        await using var harness = await OidcHarness.StartAsync(
            database.ApplicationConnectionString, Settings(), signIn: false);
        using var other = harness.Host.CreateBrowser();
        var (otherEmail, otherSecret, _) = await EnrolledAsync(harness.Host, other);
        await EnrolledAsync(harness.Host, harness.Browser, harness.Email);
        var scenario = await harness.ArrangeAsync();
        var scoped = (await harness.LoginWithScopeAsync(scenario.Client)).GetProperty("access_token").GetString()!;
        var tokens = await harness.LoginAsync();
        var pending = await harness.AuthorizeForCodeAsync();
        var verifier = harness.Verifier;

        var exit = await MfaRecoveryCommand.RunAsync(
            [
                MfaRecoveryCommand.Name,
                harness.Email,
                $"--ConnectionStrings:IdentityOperator={database.ApplicationConnectionString}"
            ],
            new StringWriter(),
            outputRedirected: false);

        Assert.Equal(1, exit);
        Assert.True((await harness.IntrospectAsync(scenario.Resource, scoped)).GetProperty("active").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, (await harness.ExchangeCodeAsync(pending["code"], verifier)).Status);
        Assert.Equal(
            HttpStatusCode.OK,
            (await harness.RefreshAsync(tokens.GetProperty("refresh_token").GetString()!)).Status);

        Assert.Equal(0, (await RecoverAsync(database, harness.Email)).Exit);

        Assert.Equal(HttpStatusCode.OK, await other.SessionStatusAsync());
        using var again = harness.Host.CreateBrowser();
        Assert.Equal("segundo_fator", await again.StageAsync(otherEmail));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await again.PostStatusAsync($"{MfaHarness.Pending}/totp", new { codigo = NextCode(harness.Host, otherSecret) }));
    }

    private static string[] References(JsonElement tokens) =>
    [
        .. OidcHarness.Payload(tokens.GetProperty("id_token").GetString()!)
            .GetProperty("amr").EnumerateArray().Select(item => item.GetString()!)
    ];
}
