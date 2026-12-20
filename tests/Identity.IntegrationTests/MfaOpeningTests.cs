using System.Net;
using System.Security.Cryptography;
using Identity.Application.Mfa;
using Identity.Application.Recovery;
using Identity.Domain.Mfa;
using Identity.Domain.Recovery;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static Identity.IntegrationTests.MfaHarness;

namespace Identity.IntegrationTests;

public sealed class MfaOpeningTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>, IAsyncLifetime
{
    private const string Unknown = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private HashSet<Guid> _known = [];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        await using var context = database.CreateAdministrativeContext();
        _known = [.. await context.MfaAuditEvents.Select(found => found.Id).ToListAsync(Cancellation)];
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    private RegistrationHost Start() => new(database.ApplicationConnectionString, Settings());

    [Theory]
    [InlineData("absent")]
    [InlineData("malformed")]
    [InlineData("unknown")]
    [InlineData("replaced")]
    [InlineData("other-account")]
    public async Task TotpConfirmation_WithoutTheCurrentOpeningPreservesIt(string defect)
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        using var other = host.CreateBrowser();
        await SignedInAsync(host, owner, "adicionar_totp");
        var (_, earlier) = await owner.StartTotpAsync();
        await ReauthenticateAsync(owner, "adicionar_totp");
        var (secret, current) = await owner.StartTotpAsync();
        await SignedInAsync(host, other, "adicionar_totp");
        var (_, foreign) = await other.StartTotpAsync();
        var presented = defect switch
        {
            "absent" => null,
            "malformed" => "curto",
            "unknown" => Unknown,
            "replaced" => earlier,
            _ => foreign
        };
        var before = await TrailAsync(MfaAuditAction.TotpAdded);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await owner.PostStatusAsync(
                $"{Enrollment}/totp/confirmacao", new { cerimonia = presented, codigo = CodeFor(host, secret) }));

        AssertUnstartedRefusal(before, await TrailAsync(MfaAuditAction.TotpAdded));
        Assert.Equal(
            HttpStatusCode.OK,
            await owner.PostStatusAsync(
                $"{Enrollment}/totp/confirmacao", new { cerimonia = current, codigo = CodeFor(host, secret) }));
    }

    [Theory]
    [InlineData("absent")]
    [InlineData("malformed")]
    [InlineData("unknown")]
    [InlineData("replaced")]
    [InlineData("other-account")]
    public async Task PasskeyConfirmation_WithoutTheCurrentOpeningPreservesIt(string defect)
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        using var other = host.CreateBrowser();
        await SignedInAsync(host, owner, "adicionar_passkey");
        var earlier = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        await ReauthenticateAsync(owner, "adicionar_passkey");
        var current = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        await SignedInAsync(host, other, "adicionar_passkey");
        var foreign = await other.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        var presented = defect switch
        {
            "absent" => null,
            "malformed" => "curto",
            "unknown" => Unknown,
            "replaced" => earlier.Opening(),
            _ => foreign.Opening()
        };
        var before = await TrailAsync(MfaAuditAction.PasskeyAdded);

        Assert.Equal(
            HttpStatusCode.BadRequest,
            await owner.PostStatusAsync(
                $"{Enrollment}/passkey",
                new { cerimonia = presented, credencial = authenticator.Register(current), nome = "Notebook" }));

        AssertUnstartedRefusal(before, await TrailAsync(MfaAuditAction.PasskeyAdded));
        Assert.Equal(HttpStatusCode.OK, await RegisterAsync(owner, authenticator, current));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SimultaneousConfirmations_OfOneOpeningLeaveOneOutcomePerStart(bool passkey)
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        var action = passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded;
        HttpStatusCode[] statuses;

        if (passkey)
        {
            var opening = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
            statuses = await Task.WhenAll(
                RegisterAsync(owner, authenticator, opening),
                RegisterAsync(owner, authenticator, opening));
        }
        else
        {
            var (secret, opening) = await owner.StartTotpAsync();
            var body = new { cerimonia = opening, codigo = CodeFor(host, secret) };
            statuses = await Task.WhenAll(
                owner.PostStatusAsync($"{Enrollment}/totp/confirmacao", body),
                owner.PostStatusAsync($"{Enrollment}/totp/confirmacao", body));
        }

        Assert.Single(statuses, status => status == HttpStatusCode.OK);
        var trail = await TrailAsync(action);
        AssertOneOutcomePerStart(trail);
        Assert.Single(trail, found => found.Result == MfaAuditResult.Applied);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConcurrentOpenings_EachEndOnce(bool passkey)
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        using var second = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await PromoteAsync(database, email);
        await owner.StageAsync(email);
        await second.StageAsync(email);
        var path = passkey ? $"{Enrollment}/passkey/opcoes" : $"{Enrollment}/totp";

        var statuses = await Task.WhenAll(owner.PostStatusAsync(path), second.PostStatusAsync(path));
        var action = passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded;
        var mine = (await TrailAsync(action)).Select(found => found.CorrelationId).ToHashSet();
        await PurgeAsync(host, TimeSpan.FromDays(1));

        Assert.Contains(HttpStatusCode.OK, statuses);
        var trail = (await TrailAsync(action)).Where(found => mine.Contains(found.CorrelationId)).ToList();
        Assert.Equal(2, trail.Count(found => found.Result == MfaAuditResult.Started));
        AssertOneOutcomePerStart(trail);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CancelledPendingSignIn_ClosesItsEnrollments(bool passkey)
    {
        await using var host = Start();
        using var browser = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await PromoteAsync(database, email);
        await browser.StageAsync(email);
        await OpenAsync(browser, passkey);

        using var cancelled = await browser.SendAsync(
            HttpMethod.Delete, MfaHarness.Pending, antiforgery: await browser.AntiforgeryAsync());

        Assert.Equal(HttpStatusCode.NoContent, cancelled.StatusCode);
        AssertClosed(await TrailAsync(passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EndedSession_ClosesItsEnrollments(bool passkey)
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        await OpenAsync(owner, passkey);

        Assert.Equal(HttpStatusCode.NoContent, await owner.DeleteStatusAsync("/api/v1/sessao"));

        AssertClosed(await TrailAsync(passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PasswordReset_ClosesPendingEnrollments(bool passkey)
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var email = await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        await OpenAsync(owner, passkey);

        await using (var scope = host.Services.CreateAsyncScope())
        {
            var account = await scope.ServiceProvider.GetRequiredService<IMfaStore>()
                .FindAccountByEmailAsync(email, Cancellation);
            var resets = scope.ServiceProvider.GetRequiredService<IPasswordResetStore>();
            var hash = RandomNumberGenerator.GetBytes(32);
            var now = host.Clock.GetUtcNow();
            Assert.True(await resets.TryReplaceAsync(
                PasswordResetToken.Issue(account!.AccountId, hash, now), Cancellation));
            Assert.True(await resets.TryResetAsync(account.AccountId, hash, "substituido", now, Cancellation));
        }

        AssertClosed(await TrailAsync(passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded));
    }

    [Fact]
    public async Task NewEmission_ClosesTheRecoveryEnrollmentUnderItsOwnLink()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (_, authorization) = await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        await browser.PostJsonAsync($"{MfaHarness.Pending}/recuperacao-operacional", new { autorizacao = authorization });
        var (secret, opening) = await browser.StartTotpAsync();
        var first = Assert.Single(
            (await TrailAsync(MfaAuditAction.RecoveryStarted)).Select(found => found.CorrelationId).Distinct());

        await RecoverAsync(database, email);
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync(
                $"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = CodeFor(host, secret) }));

        var linked = (await TrailAsync(MfaAuditAction.TotpAdded)).Where(found => found.RecoveryId is not null).ToList();
        Assert.All(linked, found => Assert.Equal(first, found.RecoveryId));
        AssertClosed(linked);
    }

    [Theory]
    [InlineData("adicionar_totp")]
    [InlineData("adicionar_passkey")]
    public async Task RefusalWithoutTrustedState_HasNoRecoveryLink(string operation)
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        var passkey = operation == "adicionar_passkey";
        var action = passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded;
        var before = await TrailAsync(action);

        await browser.PostStatusAsync(
            passkey ? $"{Enrollment}/passkey" : $"{Enrollment}/totp/confirmacao",
            new { cerimonia = Unknown, codigo = "123456" });

        var added = (await TrailAsync(action)).ExceptBy(before.Select(found => found.Id), found => found.Id).ToList();
        AssertClosed(added);
        Assert.All(added, found => Assert.Null(found.RecoveryId));
    }

    [Theory]
    [InlineData("totp", MfaAuditAction.TotpRemoved)]
    [InlineData("passkeys/qualquer", MfaAuditAction.PasskeyRemoved)]
    [InlineData("codigos-recuperacao", MfaAuditAction.RecoveryCodesRegenerated)]
    public async Task FactorChangeWithoutSession_IsRecorded(string route, MfaAuditAction action)
    {
        await using var host = Start();
        using var browser = host.CreateBrowser();
        var method = action == MfaAuditAction.RecoveryCodesRegenerated ? HttpMethod.Post : HttpMethod.Delete;

        using var response = await browser.SendAsync(
            method, $"{Factors}/{route}", antiforgery: await browser.AntiforgeryAsync());

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var trail = await TrailAsync(action);
        Assert.Equal(2, trail.Count);
        AssertClosed(trail);
    }

    [Fact]
    public async Task CeremonyOptions_CarryAFreshIdentifierAndAreNeverCached()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, "adicionar_passkey");

        using var response = await owner.PostAsync($"{Enrollment}/passkey/opcoes");
        var body = await JsonAsync(response);

        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Matches("^[A-Za-z0-9_-]{43}$", body.Opening());
        Assert.True(body.GetProperty("opcoes").TryGetProperty("challenge", out _));
    }

    [Fact]
    public async Task Reauthentication_ChecksTheOperationOfTheOpening()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, "adicionar_passkey");
        var registration = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        Assert.Equal(HttpStatusCode.OK, await RegisterAsync(owner, authenticator, registration));
        var options = $"{Factors}/reautenticacao/passkey/opcoes";
        var proof = await owner.PostJsonAsync(options, new { operacao = "remover_passkey" });
        var credential = authenticator.SignIn(proof);

        Assert.Equal(HttpStatusCode.BadRequest, await owner.PostStatusAsync(options, new { operacao = "outra" }));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await owner.PostStatusAsync(
                $"{Factors}/reautenticacao",
                new { operacao = "regenerar_codigos", cerimonia = proof.Opening(), credencial = credential }));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await owner.PostStatusAsync(
                $"{Factors}/reautenticacao",
                new { operacao = "remover_passkey", cerimonia = proof.Opening(), credencial = credential }));
    }

    private static async Task OpenAsync(Browser browser, bool passkey) =>
        await browser.PostJsonAsync(passkey ? $"{Enrollment}/passkey/opcoes" : $"{Enrollment}/totp");

    private static Task<HttpStatusCode> RegisterAsync(
        Browser browser,
        SoftwareAuthenticator authenticator,
        System.Text.Json.JsonElement opening) =>
        browser.PostStatusAsync(
            $"{Enrollment}/passkey",
            new { cerimonia = opening.Opening(), credencial = authenticator.Register(opening), nome = "Notebook" });

    private static async Task ReauthenticateAsync(Browser browser, string operation) =>
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.ReauthenticateAsync(operation, secret: RegistrationHost.Secret));

    private static async Task<string> SignedInAsync(RegistrationHost host, Browser browser, string operation)
    {
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync(email));
        await ReauthenticateAsync(browser, operation);

        return email;
    }

    private static async Task PurgeAsync(RegistrationHost host, TimeSpan ahead)
    {
        await using var scope = host.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<IMfaStore>()
            .DeleteExpiredAsync(host.Clock.GetUtcNow().Add(ahead), Cancellation);
    }

    private static void AssertClosed(IReadOnlyCollection<MfaAuditEvent> events)
    {
        Assert.NotEmpty(events);
        AssertOneOutcomePerStart(events);
        Assert.DoesNotContain(events, found => found.Result == MfaAuditResult.Applied);
    }

    private static void AssertOneOutcomePerStart(IEnumerable<MfaAuditEvent> events) =>
        Assert.All(
            events.GroupBy(found => found.CorrelationId),
            operation =>
            {
                Assert.Single(operation, found => found.Result == MfaAuditResult.Started);
                Assert.Single(
                    operation,
                    found => found.Result is MfaAuditResult.Applied or MfaAuditResult.Refused);
            });

    private static void AssertUnstartedRefusal(List<MfaAuditEvent> before, List<MfaAuditEvent> after)
    {
        var added = after.ExceptBy(before.Select(found => found.Id), found => found.Id).ToList();
        Assert.Equal(2, added.Count);
        AssertClosed(added);
    }

    private async Task<List<MfaAuditEvent>> TrailAsync(MfaAuditAction action)
    {
        await using var context = database.CreateAdministrativeContext();
        var events = context.MfaAuditEvents.AsNoTracking()
            .Where(found => found.Action == action)
            .AsEnumerable()
            .Where(found => !_known.Contains(found.Id))
            .ToList();

        return [.. events.OrderBy(found => found.Id)];
    }
}
