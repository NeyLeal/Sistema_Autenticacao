using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using Identity.Application.Sessions;
using Identity.Domain.Mfa;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static Identity.IntegrationTests.MfaHarness;

namespace Identity.IntegrationTests;

public sealed class MfaInterruptionTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>, IAsyncLifetime
{
    private const string Body = "Body";
    private const string Recovery = $"{Pending}/recuperacao-operacional";

    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private HashSet<Guid> _known = [];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync() => await ForgetTrailAsync();

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    [Theory]
    [InlineData(false, Body)]
    [InlineData(true, Body)]
    [InlineData(false, nameof(ISessionStore.UseAsync))]
    [InlineData(true, nameof(ISessionStore.UseAsync))]
    public async Task DisconnectBeforeTheConfirmationReachesTheService_RecordsItsOwnRefusalAndKeepsTheOpening(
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

        var status = await DisconnectAtAsync(owner, faults, observer, stage, path, body);

        Assert.Equal(StatusCodes.Status499ClientClosedRequest, status);
        AssertOwnRefusal((await TrailAsync(Added(passkey))).Where(found => found.Id != start.Id), start);
        Assert.Equal(HttpStatusCode.OK, await owner.PostStatusAsync(path, body));
        var applied = Assert.Single(
            await TrailAsync(Added(passkey)), found => found.Result == MfaAuditResult.Applied);
        Assert.Equal(start.CorrelationId, applied.CorrelationId);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DisconnectWhileTheCallerOfAnOpeningIsIdentified_RecordsARefusal(bool passkey)
    {
        var faults = new MfaFaults();
        var observer = new AbortObserver();
        await using var host = Start(faults, observer);
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, passkey ? "adicionar_passkey" : "adicionar_totp");
        var path = passkey ? $"{Enrollment}/passkey/opcoes" : $"{Enrollment}/totp";

        await DisconnectAtAsync(owner, faults, observer, nameof(ISessionStore.UseAsync), path, null);

        AssertOwnRefusal(await TrailAsync(Added(passkey)), null);
        Assert.Equal(HttpStatusCode.OK, await owner.PostStatusAsync(path));
    }

    [Theory]
    [InlineData(nameof(Identity.Application.Mfa.IMfaStore.FindChallengeAsync))]
    [InlineData(nameof(Identity.Application.Mfa.IMfaStore.FindAccountAsync))]
    public async Task DisconnectWhileAPendingAdministratorIsIdentified_RecordsItsOwnRefusal(string stage)
    {
        var faults = new MfaFaults();
        var observer = new AbortObserver();
        await using var host = Start(faults, observer);
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await PromoteAsync(database, email);
        Assert.Equal("cadastro_obrigatorio", await owner.StageAsync(email));
        var (secret, opening) = await owner.StartTotpAsync();
        var start = Assert.Single(await TrailAsync(MfaAuditAction.TotpAdded));
        var body = new { cerimonia = opening, codigo = CodeFor(host, secret) };

        await DisconnectAtAsync(owner, faults, observer, stage, $"{Enrollment}/totp/confirmacao", body);

        AssertOwnRefusal(
            (await TrailAsync(MfaAuditAction.TotpAdded)).Where(found => found.Id != start.Id), start);
        Assert.Equal(HttpStatusCode.OK, await owner.PostStatusAsync($"{Enrollment}/totp/confirmacao", body));
    }

    [Theory]
    [InlineData(Body, true)]
    [InlineData(nameof(Identity.Application.Mfa.IMfaStore.FindChallengeAsync), true)]
    [InlineData(nameof(Identity.Application.Mfa.IMfaStore.FindChallengeAsync), false)]
    public async Task DisconnectBeforeTheRecoveryUse_RecordsOneRefusalLinkedToTheEmission(
        string stage,
        bool validBody)
    {
        var faults = new MfaFaults();
        var observer = new AbortObserver();
        await using var host = Start(faults, observer);
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (_, authorization) = await RecoverAsync(database, email);
        var emission = Assert.Single(
            await TrailAsync(MfaAuditAction.RecoveryStarted), found => found.Result == MfaAuditResult.Started);
        using var recovering = host.CreateBrowser();
        Assert.Equal("recuperacao", await recovering.StageAsync(email));
        object body = validBody ? new { autorizacao = authorization } : new[] { "invalido" };

        await DisconnectAtAsync(recovering, faults, observer, stage, Recovery, body);

        var trail = await TrailAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        AssertOwnRefusal(trail, emission);
        Assert.All(trail, found => Assert.Equal(emission.RecoveryId, found.RecoveryId));
        Assert.Equal(
            HttpStatusCode.OK,
            await recovering.PostStatusAsync(Recovery, new { autorizacao = authorization }));
    }

    [Theory]
    [InlineData("POST", $"{Enrollment}/totp", MfaAuditAction.TotpAdded)]
    [InlineData("POST", $"{Enrollment}/totp/confirmacao", MfaAuditAction.TotpAdded)]
    [InlineData("POST", $"{Enrollment}/passkey/opcoes", MfaAuditAction.PasskeyAdded)]
    [InlineData("POST", $"{Enrollment}/passkey", MfaAuditAction.PasskeyAdded)]
    [InlineData("DELETE", $"{Factors}/totp", MfaAuditAction.TotpRemoved)]
    [InlineData("DELETE", $"{Factors}/passkeys/AAAA", MfaAuditAction.PasskeyRemoved)]
    [InlineData("POST", $"{Factors}/codigos-recuperacao", MfaAuditAction.RecoveryCodesRegenerated)]
    [InlineData("POST", Recovery, MfaAuditAction.RecoveryAuthorizationUsed)]
    public async Task AddressLimit_RecordsTheBlockedOperationWithItsOwnCorrelation(
        string method,
        string path,
        MfaAuditAction action)
    {
        await using var host = Limited(audits: 60);
        await SendFromAsync(host, method, path, "203.0.113.1");
        await ForgetTrailAsync();

        Assert.Equal(HttpStatusCode.TooManyRequests, await SendFromAsync(host, method, path, "203.0.113.1"));

        var trail = await TrailAsync(action);
        AssertOwnRefusal(trail, null);
        Assert.All(trail, found => Assert.Null(found.RecoveryId));
    }

    [Fact]
    public async Task AddressLimit_CapsAuditWritesAcrossOriginsUntilTheNextWindow()
    {
        await using var host = Limited(audits: 3);
        var origins = Enumerable.Range(1, 4).Select(suffix => $"198.51.100.{suffix}").ToArray();
        const string path = $"{Factors}/totp";

        foreach (var origin in origins)
        {
            await SendFromAsync(host, "DELETE", path, origin);
        }

        await ForgetTrailAsync();

        var blocked = await Task.WhenAll(Enumerable.Range(0, 24)
            .Select(index => SendFromAsync(host, "DELETE", path, origins[index % origins.Length])));

        Assert.All(blocked, status => Assert.Equal(HttpStatusCode.TooManyRequests, status));
        var trail = await TrailAsync(MfaAuditAction.TotpRemoved);
        Assert.Equal(6, trail.Count);
        Assert.Equal(3, trail.Select(found => found.CorrelationId).Distinct().Count());

        host.Clock.Advance(TimeSpan.FromSeconds(61));
        await SendFromAsync(host, "DELETE", path, origins[0]);
        await ForgetTrailAsync();

        Assert.Equal(HttpStatusCode.TooManyRequests, await SendFromAsync(host, "DELETE", path, origins[0]));
        AssertOwnRefusal(await TrailAsync(MfaAuditAction.TotpRemoved), null);
    }

    [Fact]
    public async Task AddressLimit_StillBlocksTheOperationWhenTheTrailIsUnavailable()
    {
        await using var host = Limited(audits: 60);
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        Assert.Equal(HttpStatusCode.NoContent, await owner.TrySignInAsync(email));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret));
        await using var context = database.CreateAdministrativeContext();
        await context.Database.ExecuteSqlRawAsync(
            "ALTER TABLE audit.MfaAuditEvents WITH NOCHECK ADD CONSTRAINT CK_Throttle_Test CHECK ([Action] < 0)",
            Cancellation);

        try
        {
            using var response = await owner.PostAsync($"{Enrollment}/totp");

            Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
            Assert.NotNull(response.Headers.RetryAfter);
            Assert.Empty(await TrailAsync(MfaAuditAction.TotpAdded));
            var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);
            Assert.False(await context.TotpFactors.AnyAsync(factor => factor.AccountId == account.Id, Cancellation));
        }
        finally
        {
            await context.Database.ExecuteSqlRawAsync(
                "ALTER TABLE audit.MfaAuditEvents DROP CONSTRAINT CK_Throttle_Test", CancellationToken.None);
        }
    }

    [Fact]
    public async Task AddressLimit_DoesNotRetryAFailedAuditWrite()
    {
        var faults = new MfaFaults();
        await using var host = Limited(audits: 3, faults);
        const string path = $"{Factors}/totp";
        const string origin = "192.0.2.10";
        await SendFromAsync(host, "DELETE", path, origin);
        var earlier = faults.AuditWrites;
        faults.LostAuditConfirmations = int.MaxValue;

        var blocked = await Task.WhenAll(
            Enumerable.Range(0, 24).Select(_ => SendFromAsync(host, "DELETE", path, origin)));

        Assert.All(blocked, status => Assert.Equal(HttpStatusCode.TooManyRequests, status));
        Assert.Equal(3, faults.AuditWrites - earlier);
    }

    [Theory]
    [InlineData("authorization-expired")]
    [InlineData("authorization-consumed")]
    public async Task RecoveryUseOfASpentAuthorization_IsCountedAndNotAttributedToTheEmission(string cause)
    {
        await using var host = Start(new MfaFaults(), new AbortObserver());
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (_, authorization) = await RecoverAsync(database, email);
        using var recovering = host.CreateBrowser();
        Assert.Equal("recuperacao", await recovering.StageAsync(email));
        await SpendAuthorizationAsync(host, email, cause);
        await ForgetTrailAsync();

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await recovering.PostStatusAsync(Recovery, new { autorizacao = authorization }));

        var trail = await TrailAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        AssertOwnRefusal(trail, null);
        Assert.All(trail, found => Assert.Null(found.RecoveryId));
        await using var context = database.CreateAdministrativeContext();
        var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);
        Assert.Equal(1, account.AccessFailedCount);
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("stamp")]
    [InlineData("replaced")]
    [InlineData("query")]
    [InlineData("authorization-expired")]
    [InlineData("authorization-consumed")]
    public async Task EarlyRecoveryRefusalWithoutATrustedLink_IsRecordedWithoutTheEmission(string cause)
    {
        var faults = new MfaFaults();
        var observer = new AbortObserver();
        await using var host = Start(faults, observer);
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (_, authorization) = await RecoverAsync(database, email);
        using var recovering = host.CreateBrowser();
        Assert.Equal("recuperacao", await recovering.StageAsync(email));
        await ForgetTrailAsync();

        await DisconnectAtAsync(
            recovering,
            faults,
            observer,
            Body,
            Recovery,
            new { autorizacao = authorization },
            () => InvalidateAsync(host, faults, email, cause));

        var trail = await TrailAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        AssertOwnRefusal(trail, null);
        Assert.All(trail, found => Assert.Null(found.RecoveryId));
        Assert.Equal(
            cause == "query",
            host.Logs.Any(entry => entry.StartsWith("Recovery link was not resolved", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task RecoveryRefusalFromAnEnrollmentStage_IsNotAttributedToTheEmission()
    {
        await using var host = Start(new MfaFaults(), new AbortObserver());
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (_, authorization) = await RecoverAsync(database, email);
        using var recovering = host.CreateBrowser();
        Assert.Equal("recuperacao", await recovering.StageAsync(email));
        Assert.Equal(
            HttpStatusCode.OK,
            await recovering.PostStatusAsync(Recovery, new { autorizacao = authorization }));
        await ForgetTrailAsync();

        Assert.NotEqual(
            HttpStatusCode.OK,
            await recovering.PostStatusAsync(Recovery, new { autorizacao = authorization }));

        var trail = await TrailAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        AssertOwnRefusal(trail, null);
        Assert.All(trail, found => Assert.Null(found.RecoveryId));
    }

    [Theory]
    [InlineData(1, HttpStatusCode.Unauthorized)]
    [InlineData(2, HttpStatusCode.InternalServerError)]
    public async Task RefusalWhoseConfirmationIsLost_IsStoredOnlyOnce(int lost, HttpStatusCode expected)
    {
        var faults = new MfaFaults { LostAuditConfirmations = lost };
        await using var host = Start(faults, new AbortObserver());
        using var browser = host.CreateBrowser();

        Assert.Equal(expected, await browser.DeleteStatusAsync($"{Factors}/totp"));

        AssertOwnRefusal(await TrailAsync(MfaAuditAction.TotpRemoved), null);
    }

    [Fact]
    public async Task EarlyRefusalThatCannotBeStored_IsDiagnosedAndKeepsTheOriginalOutcome()
    {
        var faults = new MfaFaults();
        var observer = new AbortObserver();
        await using var host = Start(faults, observer);
        using var owner = host.CreateBrowser();
        await SignedInAsync(host, owner, "adicionar_totp");
        var (path, body) = await PrepareAsync(host, owner, null!, false);
        await ForgetTrailAsync();
        await using var context = database.CreateAdministrativeContext();
        await context.Database.ExecuteSqlRawAsync(
            "ALTER TABLE audit.MfaAuditEvents WITH NOCHECK ADD CONSTRAINT CK_Early_Test CHECK ([Action] < 0)",
            Cancellation);

        try
        {
            var status = await DisconnectAtAsync(owner, faults, observer, Body, path, body);

            Assert.Equal(StatusCodes.Status499ClientClosedRequest, status);
            Assert.Contains(
                "Early refusal of TotpAdded was not audited: DbUpdateException",
                host.Logs.Select(entry => entry.Trim()));
            Assert.Empty(await TrailAsync(MfaAuditAction.TotpAdded));
        }
        finally
        {
            await context.Database.ExecuteSqlRawAsync(
                "ALTER TABLE audit.MfaAuditEvents DROP CONSTRAINT CK_Early_Test", CancellationToken.None);
        }

        Assert.Equal(HttpStatusCode.OK, await owner.PostStatusAsync(path, body));
    }

    private async Task InvalidateAsync(RegistrationHost host, MfaFaults faults, string email, string cause)
    {
        if (cause == "expired")
        {
            host.Clock.Advance(TimeSpan.FromHours(1));
        }
        else if (cause == "stamp")
        {
            await using var context = database.CreateAdministrativeContext();
            await context.Users
                .Where(user => user.Email == email)
                .ExecuteUpdateAsync(
                    setters => setters.SetProperty(user => user.SecurityStamp, Guid.NewGuid().ToString("N")),
                    Cancellation);
        }
        else if (cause.StartsWith("authorization-", StringComparison.Ordinal))
        {
            await SpendAuthorizationAsync(host, email, cause);
        }
        else if (cause == "replaced")
        {
            await RecoverAsync(database, email);
        }
        else
        {
            faults.FailRecoveryCorrelationReads = true;
        }
    }

    private async Task SpendAuthorizationAsync(RegistrationHost host, string email, string cause)
    {
        await using var context = database.CreateAdministrativeContext();
        var accountId = await context.Users
            .Where(user => user.Email == email)
            .Select(user => user.Id)
            .SingleAsync(Cancellation);
        var emission = context.MfaRecoveries.Where(recovery => recovery.AccountId == accountId);
        var now = host.Clock.GetUtcNow();
        DateTimeOffset? consumedAt = now;
        var changed = cause == "authorization-expired"
            ? await emission.ExecuteUpdateAsync(
                setters => setters.SetProperty(recovery => recovery.ExpiresAt, now),
                Cancellation)
            : await emission.ExecuteUpdateAsync(
                setters => setters.SetProperty(recovery => recovery.ConsumedAt, consumedAt),
                Cancellation);
        Assert.Equal(1, changed);
    }

    private RegistrationHost Limited(int audits, MfaFaults? faults = null)
    {
        var settings = Settings();
        settings["RateLimits:MfaRequestsPerMinutePerAddress"] = "1";
        settings["RateLimits:MfaThrottleAuditsPerMinute"] = audits.ToString(CultureInfo.InvariantCulture);

        return new RegistrationHost(
            database.ApplicationConnectionString,
            settings,
            configureServices: faults is null ? null : FaultyMfaStore.Install(faults));
    }

    private RegistrationHost Start(MfaFaults faults, AbortObserver observer) =>
        new(database.ApplicationConnectionString, Settings(), configureServices: services =>
        {
            FaultyMfaStore.Install(faults)(services);
            PausingSessionStore.Install(faults)(services);
            services.AddSingleton<IStartupFilter>(observer);
            services.AddSingleton<IStartupFilter>(new PausingBody(faults));
        });

    private static async Task<HttpStatusCode> SendFromAsync(
        RegistrationHost host,
        string method,
        string path,
        string origin)
    {
        using var browser = host.CreateBrowser();
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        request.Headers.Add(RegistrationHost.RemoteAddressHeader, origin);
        using var response = await browser.SendAsync(request);

        return response.StatusCode;
    }

    private static void AssertOwnRefusal(IEnumerable<MfaAuditEvent> events, MfaAuditEvent? other)
    {
        var refusal = events.ToList();

        Assert.Equal(
            [MfaAuditResult.Refused, MfaAuditResult.Started],
            refusal.Select(found => found.Result).Order());
        var correlation = Assert.Single(refusal.Select(found => found.CorrelationId).Distinct());
        Assert.NotEqual(other?.CorrelationId, correlation);
    }

    private static MfaAuditAction Added(bool passkey) =>
        passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded;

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

    private static async Task<int> DisconnectAtAsync(
        Browser browser,
        MfaFaults faults,
        AbortObserver observer,
        string stage,
        string path,
        object? body,
        Func<Task>? whilePaused = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path);
        request.Content = body is null ? null : JsonContent.Create(body);
        request.Headers.Add(Browser.AntiforgeryHeader, await browser.AntiforgeryAsync());
        using var client = new CancellationTokenSource();
        faults.PausedMethod = stage;
        observer.Path = path;
        var sending = browser.SendAsync(request, client.Token);
        await faults.Paused.Task.WaitAsync(Patience, Cancellation);

        if (whilePaused is not null)
        {
            await whilePaused();
        }

        await client.CancelAsync();
        await observer.Aborted.Task.WaitAsync(Patience, Cancellation);
        faults.Resume.SetResult();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);

        return await observer.Completed.Task.WaitAsync(Patience, Cancellation);
    }

    private static async Task SignedInAsync(RegistrationHost host, Browser browser, string operation)
    {
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        Assert.Equal(HttpStatusCode.NoContent, await browser.TrySignInAsync(email));
        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.ReauthenticateAsync(operation, secret: RegistrationHost.Secret));
    }

    private async Task ForgetTrailAsync()
    {
        await using var context = database.CreateAdministrativeContext();
        _known = [.. await context.MfaAuditEvents.Select(found => found.Id).ToListAsync(Cancellation)];
    }

    private async Task<List<MfaAuditEvent>> TrailAsync(MfaAuditAction action)
    {
        await using var context = database.CreateAdministrativeContext();
        var events = await context.MfaAuditEvents.AsNoTracking()
            .Where(found => found.Action == action)
            .ToListAsync(Cancellation);

        return [.. events.Where(found => !_known.Contains(found.Id)).OrderBy(found => found.Id)];
    }
}
