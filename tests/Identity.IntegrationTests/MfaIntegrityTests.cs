using System.Net;
using System.Net.Http.Json;
using Identity.Api.Commands;
using Identity.Application.Mfa;
using Identity.Application.Sessions;
using Identity.Domain.Mfa;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static Identity.IntegrationTests.MfaHarness;

namespace Identity.IntegrationTests;

public sealed class MfaIntegrityTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>, IAsyncLifetime
{
    private HashSet<Guid> _known = [];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        await using var context = database.CreateAdministrativeContext();
        _known = [.. await context.MfaAuditEvents.Select(found => found.Id).ToListAsync(Cancellation)];
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    private RegistrationHost Start(MfaFaults faults, AbortObserver? observer = null) =>
        new(database.ApplicationConnectionString, Settings(), configureServices: services =>
        {
            FaultyMfaStore.Install(faults)(services);

            if (observer is not null)
            {
                services.AddSingleton<IStartupFilter>(observer);
            }
        });

    [Fact]
    public async Task PasskeyCeremonyThatExpiresBeforeConsumption_IsRefusedUnderItsStart()
    {
        var faults = new MfaFaults();
        await using var host = Start(faults);
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = await SignedInAsync(host, owner, "adicionar_passkey");
        var options = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        faults.BeforeAccountTransaction = () => host.Clock.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(HttpStatusCode.BadRequest, await RegisterAsync(owner, authenticator, options));

        var trail = await TrailAsync(MfaAuditAction.PasskeyAdded);
        Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(trail));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        await using var context = database.CreateAdministrativeContext();
        var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);
        Assert.False(await context.Passkeys.AnyAsync(passkey => passkey.UserId == account.Id, Cancellation));
        Assert.False(await context.MfaChallenges.AnyAsync(
            challenge => challenge.AccountId == account.Id
                && challenge.Purpose == MfaChallengePurpose.PasskeyRegistration,
            Cancellation));
    }

    [Fact]
    public async Task RefusalThatCannotBeStored_LeavesNoHalfOperationAndCanBeRetried()
    {
        await using var host = Start(new MfaFaults());
        using var browser = host.CreateBrowser();

        await using (await RejectAsync(MfaAuditResult.Refused))
        {
            Assert.Equal(HttpStatusCode.InternalServerError, await browser.DeleteStatusAsync($"{Factors}/totp"));
            Assert.Empty(await TrailAsync(MfaAuditAction.TotpRemoved));
        }

        Assert.Equal(HttpStatusCode.Unauthorized, await browser.DeleteStatusAsync($"{Factors}/totp"));
        Assert.Equal(
            [MfaAuditResult.Refused, MfaAuditResult.Started],
            Outcomes(await TrailAsync(MfaAuditAction.TotpRemoved)));
    }

    [Fact]
    public async Task RecoveryLinkedEventsThatCannotBeStored_AreRejectedTogether()
    {
        await using var host = Start(new MfaFaults());
        await using var scope = host.Services.CreateAsyncScope();
        var enrollment = scope.ServiceProvider.GetRequiredService<FactorEnrollment>();

        await using (await RejectAsync(MfaAuditAction.RecoveryCompleted))
        {
            await Assert.ThrowsAnyAsync<DbUpdateException>(
                () => enrollment.RefuseAsync(MfaAuditAction.TotpAdded, Guid.NewGuid()));
        }

        Assert.Empty(await TrailAsync(MfaAuditAction.TotpAdded));
        Assert.Empty(await TrailAsync(MfaAuditAction.RecoveryCompleted));

        await enrollment.RefuseAsync(MfaAuditAction.TotpAdded, Guid.NewGuid());

        Assert.Equal(2, (await TrailAsync(MfaAuditAction.TotpAdded)).Count);
        Assert.Equal(2, (await TrailAsync(MfaAuditAction.RecoveryCompleted)).Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConfirmationWhoseOutcomeCannotBeStored_AppliesNoFactor(bool passkey)
    {
        await using var host = Start(new MfaFaults());
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        var confirm = await OpenAsync(host, owner, authenticator, passkey);

        await using (await RejectAsync(MfaAuditResult.Applied))
        {
            Assert.Equal(HttpStatusCode.InternalServerError, await confirm());
        }

        await AssertNoFactorAsync(email);
        var trail = await TrailAsync(Added(passkey));
        Assert.Equal(
            [passkey ? MfaAuditResult.Refused : MfaAuditResult.AttemptRefused, MfaAuditResult.Started],
            Outcomes(trail).OrderBy(result => result == MfaAuditResult.Started));
    }

    [Theory]
    [InlineData(false, nameof(IMfaStore.TryAcceptTotpStepAsync))]
    [InlineData(false, nameof(IMfaStore.OpenSessionAsync))]
    [InlineData(true, nameof(IMfaStore.AddPasskeyAsync))]
    [InlineData(true, nameof(IMfaStore.OpenSessionAsync))]
    public async Task ClientDisconnectInsideTheConfirmation_RevertsItUnderTheOriginalCorrelation(
        bool passkey,
        string stage)
    {
        var faults = new MfaFaults();
        var observer = new AbortObserver();
        await using var host = Start(faults, observer);
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        var (path, body) = await PrepareAsync(host, owner, authenticator, passkey);
        var start = Assert.Single(await TrailAsync(Added(passkey)));

        await DisconnectAtAsync(owner, faults, observer, stage, path, body);

        await AssertNoFactorAsync(email);
        var trail = await TrailAsync(Added(passkey));
        Assert.Equal(
            [MfaAuditResult.Started, passkey ? MfaAuditResult.Refused : MfaAuditResult.AttemptRefused],
            trail.Select(found => found.Result));
        Assert.All(trail, found => Assert.Equal(start.CorrelationId, found.CorrelationId));

        Assert.Equal(passkey ? HttpStatusCode.BadRequest : HttpStatusCode.OK, await owner.PostStatusAsync(path, body));

        var terminal = Assert.Single(
            await TrailAsync(Added(passkey)),
            found => found.CorrelationId == start.CorrelationId
                && found.Result is MfaAuditResult.Applied or MfaAuditResult.Refused);
        Assert.Equal(passkey ? MfaAuditResult.Refused : MfaAuditResult.Applied, terminal.Result);
    }

    [Theory]
    [InlineData(false, nameof(IMfaStore.FindTotpAsync))]
    [InlineData(true, nameof(IMfaStore.FindChallengeAsync))]
    [InlineData(true, nameof(IMfaStore.FindAccountAsync))]
    public async Task ClientDisconnectWhileTheOpeningIsBeingChecked_RecordsARefusalAndKeepsTheOpening(
        bool passkey,
        string stage)
    {
        var faults = new MfaFaults();
        var observer = new AbortObserver();
        await using var host = Start(faults, observer);
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        var (path, body) = await PrepareAsync(host, owner, authenticator, passkey);
        var start = Assert.Single(await TrailAsync(Added(passkey)));

        await DisconnectAtAsync(owner, faults, observer, stage, path, body);

        var refusal = (await TrailAsync(Added(passkey))).Where(found => found.Id != start.Id).ToList();

        if (stage == nameof(IMfaStore.FindAccountAsync))
        {
            Assert.Equal([MfaAuditResult.AttemptRefused], Outcomes(refusal));
            Assert.Equal(start.CorrelationId, refusal[0].CorrelationId);
        }
        else
        {
            Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(refusal));
            Assert.NotEqual(start.CorrelationId, Assert.Single(refusal.Select(found => found.CorrelationId).Distinct()));
        }

        Assert.Equal(HttpStatusCode.OK, await owner.PostStatusAsync(path, body));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConfirmationConcurrentWithThePurge_EndsOnce(bool passkey)
    {
        var faults = new MfaFaults();
        await using var host = Start(faults);
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        var confirm = await OpenAsync(host, owner, authenticator, passkey);
        faults.PausedMethod = passkey ? nameof(IMfaStore.AddPasskeyAsync) : nameof(IMfaStore.TryAcceptTotpStepAsync);
        var confirming = confirm();
        await faults.Paused.Task.WaitAsync(TimeSpan.FromSeconds(30), Cancellation);
        await using var scope = host.Services.CreateAsyncScope();

        var purging = scope.ServiceProvider.GetRequiredService<IMfaStore>()
            .DeleteExpiredAsync(host.Clock.GetUtcNow().AddDays(1), Cancellation);
        await Task.WhenAny(purging, Task.Delay(TimeSpan.FromSeconds(1), Cancellation));
        faults.Resume.SetResult();
        await confirming;
        await purging;

        var trail = await TrailAsync(Added(passkey));
        Assert.Single(trail, found => found.Result == MfaAuditResult.Started);
        Assert.Single(trail, found => found.Result is MfaAuditResult.Applied or MfaAuditResult.Refused);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SessionEndedWhileAnEnrollmentIsOpening_ClosesIt(bool passkey)
    {
        var faults = new MfaFaults();
        await using var host = Start(faults);
        using var owner = host.CreateBrowser();
        var email = await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        byte[] session;

        await using (var context = database.CreateAdministrativeContext())
        {
            var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);
            session = (await context.Sessions.AsNoTracking()
                .SingleAsync(found => found.AccountId == account.Id, Cancellation)).TokenHash;
        }

        faults.PausedMethod = passkey ? nameof(IMfaStore.SaveChallengeAsync) : nameof(IMfaStore.ReplaceTotpAsync);
        var opening = owner.PostStatusAsync(passkey ? $"{Enrollment}/passkey/opcoes" : $"{Enrollment}/totp");
        await faults.Paused.Task.WaitAsync(TimeSpan.FromSeconds(30), Cancellation);
        await using var scope = host.Services.CreateAsyncScope();

        var ending = scope.ServiceProvider.GetRequiredService<ISessionStore>().EndAsync(session, Cancellation);
        await Task.WhenAny(ending, Task.Delay(TimeSpan.FromSeconds(1), Cancellation));
        faults.Resume.SetResult();
        await opening;
        await ending;

        var trail = await TrailAsync(Added(passkey));
        Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(trail));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
    }

    [Fact]
    public async Task RefusedRecoveryCommand_WarnsWhenTheRefusalCannotBeStored()
    {
        var output = new StringWriter();
        var operation = $"--ConnectionStrings:IdentityOperator={database.AdministrativeConnectionString}";
        int exit;

        await using (await RejectAsync(MfaAuditResult.Refused))
        {
            exit = await MfaRecoveryCommand.RunAsync(
                [MfaRecoveryCommand.Name, "conta@example.com", operation], output, outputRedirected: true);
        }

        Assert.Equal(1, exit);
        Assert.Contains("não foi registrada na trilha de auditoria", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("conta@example.com", output.ToString(), StringComparison.Ordinal);
        Assert.Empty(await TrailAsync(MfaAuditAction.RecoveryStarted));
    }

    private static MfaAuditAction Added(bool passkey) =>
        passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded;

    private static List<MfaAuditResult> Outcomes(IEnumerable<MfaAuditEvent> events) =>
        [.. events.Select(found => found.Result).Order()];

    private static Task<HttpStatusCode> RegisterAsync(
        Browser browser,
        SoftwareAuthenticator authenticator,
        System.Text.Json.JsonElement options) =>
        browser.PostStatusAsync(
            $"{Enrollment}/passkey",
            new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" });

    private static async Task<Func<Task<HttpStatusCode>>> OpenAsync(
        RegistrationHost host,
        Browser browser,
        SoftwareAuthenticator authenticator,
        bool passkey)
    {
        var (path, body) = await PrepareAsync(host, browser, authenticator, passkey);

        return () => browser.PostStatusAsync(path, body);
    }

    private static async Task<(string Path, object Body)> PrepareAsync(
        RegistrationHost host,
        Browser browser,
        SoftwareAuthenticator authenticator,
        bool passkey)
    {
        if (passkey)
        {
            var options = await browser.PostJsonAsync($"{Enrollment}/passkey/opcoes");

            return (
                $"{Enrollment}/passkey",
                new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" });
        }

        var (secret, opening) = await browser.StartTotpAsync();

        return ($"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = CodeFor(host, secret) });
    }

    private static async Task DisconnectAtAsync(
        Browser browser,
        MfaFaults faults,
        AbortObserver observer,
        string stage,
        string path,
        object body)
    {
        var patience = TimeSpan.FromSeconds(30);
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(body) };
        request.Headers.Add(Browser.AntiforgeryHeader, await browser.AntiforgeryAsync());
        using var client = new CancellationTokenSource();
        faults.PausedMethod = stage;
        observer.Path = path;
        var sending = browser.SendAsync(request, client.Token);
        await faults.Paused.Task.WaitAsync(patience, Cancellation);

        await client.CancelAsync();
        await observer.Aborted.Task.WaitAsync(patience, Cancellation);
        faults.Resume.SetResult();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
        Assert.Equal(StatusCodes.Status499ClientClosedRequest, await observer.Completed.Task.WaitAsync(patience, Cancellation));
    }

    private static async Task<string> SignedInAsync(RegistrationHost host, Browser browser, string operation)
    {
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync(email));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.ReauthenticateAsync(operation, secret: RegistrationHost.Secret));

        return email;
    }

    private async Task AssertNoFactorAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();
        var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);
        Assert.False(await context.Passkeys.AnyAsync(passkey => passkey.UserId == account.Id, Cancellation));
        Assert.False(await context.TotpFactors.AnyAsync(
            factor => factor.AccountId == account.Id && factor.ConfirmedAt != null, Cancellation));
    }

    private Task<Rejection> RejectAsync(MfaAuditResult result) =>
        AddRejectionAsync($"[Result] <> {(int)result}");

    private Task<Rejection> RejectAsync(MfaAuditAction action) =>
        AddRejectionAsync($"[Action] <> {(int)action}");

    private async Task<Rejection> AddRejectionAsync(string condition)
    {
        await using var context = database.CreateAdministrativeContext();
        var statement = "ALTER TABLE audit.MfaAuditEvents WITH NOCHECK ADD CONSTRAINT CK_Rejection_Test CHECK ("
            + condition + ")";
        await context.Database.ExecuteSqlRawAsync(statement, Cancellation);

        return new Rejection(database);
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

    private sealed class Rejection(DatabaseFixture database) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            await using var context = database.CreateAdministrativeContext();
            await context.Database.ExecuteSqlRawAsync(
                "ALTER TABLE audit.MfaAuditEvents DROP CONSTRAINT CK_Rejection_Test", CancellationToken.None);
        }
    }
}
