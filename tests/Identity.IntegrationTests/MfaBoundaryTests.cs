using System.Net;
using Identity.Api.Commands;
using Identity.Application.Mfa;
using Identity.Application.Sessions;
using Identity.Domain.Mfa;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static Identity.IntegrationTests.MfaHarness;

namespace Identity.IntegrationTests;

public sealed class MfaBoundaryTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private RegistrationHost Start() => new(database.ApplicationConnectionString, Settings());

    [Fact]
    public async Task LockedAccount_CannotFinishAPasskeySignIn()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        var registration = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        await owner.PostJsonAsync(
            $"{Enrollment}/passkey", new { cerimonia = registration.Opening(), credencial = authenticator.Register(registration), nome = "Notebook" });
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        var options = await browser.PostJsonAsync($"{MfaHarness.Pending}/passkey/opcoes");
        await LockAsync(host, email);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{MfaHarness.Pending}/passkey", new { cerimonia = options.Opening(), credencial = authenticator.SignIn(options) }));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LockedAccount_CannotOpenASessionByEnrolling(bool passkey)
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var browser = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await PromoteAsync(database, email);
        await browser.StageAsync(email);
        var path = passkey ? $"{Enrollment}/passkey" : $"{Enrollment}/totp/confirmacao";
        object body;

        if (passkey)
        {
            var options = await browser.PostJsonAsync($"{Enrollment}/passkey/opcoes");
            body = new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" };
        }
        else
        {
            var (secret, opening) = await browser.StartTotpAsync();
            body = new { cerimonia = opening, codigo = CodeFor(host, secret) };
        }

        await LockAsync(host, email);
        var expected = passkey ? MfaAuditResult.Refused : MfaAuditResult.AttemptRefused;
        var refusals = await RefusalsAsync(passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded, expected);

        Assert.Equal(HttpStatusCode.Unauthorized, await browser.PostStatusAsync(path, body));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
        Assert.Equal(
            refusals + 1,
            await RefusalsAsync(passkey ? MfaAuditAction.PasskeyAdded : MfaAuditAction.TotpAdded, expected));
    }

    [Fact]
    public async Task EndedSession_CannotUseOrObtainAProof()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, codes) = await EnrolledAsync(host, owner);
        var (accountId, sessionHash) = await SessionAsync(email);
        Assert.Equal(
            HttpStatusCode.NoContent,
            await owner.PostStatusAsync(
                $"{Factors}/reautenticacao",
                new { operacao = "regenerar_codigos", codigoRecuperacao = codes[0] }));
        await using (var context = database.CreateAdministrativeContext())
        {
            await context.Sessions.Where(session => session.AccountId == accountId)
                .ExecuteDeleteAsync(Cancellation);
        }

        await using var scope = host.Services.CreateAsyncScope();
        var factors = scope.ServiceProvider.GetRequiredService<FactorManagement>();
        var refusals = await RefusalsAsync(MfaAuditAction.RecoveryCodesRegenerated);
        var changed = await factors.RegenerateRecoveryCodesAsync(accountId, sessionHash, Cancellation);
        var proven = await factors.ReauthenticateAsync(
            accountId,
            sessionHash,
            MfaOperation.RegenerateRecoveryCodes,
            new ReauthenticationProof(null, null, codes[1], null),
            Cancellation);

        Assert.Equal(MfaStatus.ReauthenticationRequired, changed.Status);
        Assert.Equal(MfaStatus.InvalidCredentials, proven.Status);
        Assert.Equal(refusals + 1, await RefusalsAsync(MfaAuditAction.RecoveryCodesRegenerated));
        await using var after = database.CreateAdministrativeContext();
        Assert.Equal(9, await after.RecoveryCodes.CountAsync(code => code.AccountId == accountId, Cancellation));
    }

    [Fact]
    public async Task ChangedCredentials_InvalidateThePendingProof()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, codes) = await EnrolledAsync(host, owner);
        var (accountId, sessionHash) = await SessionAsync(email);

        await using var scope = host.Services.CreateAsyncScope();
        var factors = scope.ServiceProvider.GetRequiredService<FactorManagement>();
        var stale = await factors.ReauthenticateAsync(
            accountId,
            sessionHash,
            MfaOperation.RegenerateRecoveryCodes,
            new ReauthenticationProof(null, null, null, Passkey(), "versao-anterior"),
            Cancellation);
        var proven = await factors.ReauthenticateAsync(
            accountId,
            sessionHash,
            MfaOperation.RegenerateRecoveryCodes,
            new ReauthenticationProof(null, null, codes[0], null),
            Cancellation);
        await RotateStampAsync(accountId);
        var changed = await factors.RegenerateRecoveryCodesAsync(accountId, sessionHash, Cancellation);

        Assert.Equal(MfaStatus.InvalidCredentials, stale.Status);
        Assert.Equal(MfaStatus.Done, proven.Status);
        Assert.Equal(MfaStatus.ReauthenticationRequired, changed.Status);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OperationalRecovery_RechecksTheProvisionalStateWhenConsumingIt(bool expired)
    {
        await using var host = Start();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        var (_, authorization) = await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        Assert.Equal("recuperacao", await browser.StageAsync(email));
        await using var scope = host.Services.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<IMfaStore>();
        var account = (await store.FindAccountByEmailAsync(email, Cancellation))!;
        await using var context = database.CreateAdministrativeContext();
        var challenge = await context.MfaChallenges.AsNoTracking()
            .SingleAsync(found => found.AccountId == account.AccountId, Cancellation);

        if (expired)
        {
            host.Clock.Advance(MfaChallenge.PendingLifetime);
        }
        else
        {
            await RotateStampAsync(account.AccountId);
        }

        var result = await scope.ServiceProvider.GetRequiredService<PendingSignIn>()
            .AcceptRecoveryAsync(new Identity.Application.Mfa.Pending(challenge, account), authorization, Cancellation);

        Assert.Equal(MfaStatus.InvalidCredentials, result.Status);
        var recovery = await context.MfaRecoveries.AsNoTracking()
            .SingleAsync(found => found.AccountId == account.AccountId, Cancellation);
        Assert.Null(recovery.ConsumedAt);
    }

    [Fact]
    public async Task OperationalRecovery_IsRestrictedToTheOperatorAndLeavesNothingBehindWhenRefused()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (accountId, _) = await SessionAsync(email);
        var application = $"--ConnectionStrings:IdentityOperator={database.ApplicationConnectionString}";
        var operation = $"--ConnectionStrings:IdentityOperator={database.AdministrativeConnectionString}";
        var refused = new StringWriter();
        var refusals = await RefusalsAsync(MfaAuditAction.RecoveryStarted);

        Assert.Equal(1, await MfaRecoveryCommand.RunAsync(
            [MfaRecoveryCommand.Name, email, operation], refused, outputRedirected: true));
        Assert.Equal(1, await MfaRecoveryCommand.RunAsync(
            [MfaRecoveryCommand.Name, email, $"--ConnectionStrings:Identity={database.ApplicationConnectionString}"],
            refused,
            outputRedirected: false));
        Assert.Equal(1, await MfaRecoveryCommand.RunAsync(
            [MfaRecoveryCommand.Name, email, application], refused, outputRedirected: false));

        Assert.Equal(HttpStatusCode.OK, await owner.SessionStatusAsync());
        Assert.Equal(refusals + 3, await RefusalsAsync(MfaAuditAction.RecoveryStarted));
        await using var context = database.CreateAdministrativeContext();
        Assert.True(await context.TotpFactors.AnyAsync(factor => factor.AccountId == accountId, Cancellation));
        Assert.Equal(10, await context.RecoveryCodes.CountAsync(code => code.AccountId == accountId, Cancellation));
        Assert.False(await context.MfaRecoveries.AnyAsync(found => found.AccountId == accountId, Cancellation));

        var accepted = new StringWriter();
        Assert.Equal(0, await MfaRecoveryCommand.RunAsync(
            [MfaRecoveryCommand.Name, email, operation], accepted, outputRedirected: false));
        Assert.Equal(HttpStatusCode.Unauthorized, await owner.SessionStatusAsync());
    }

    [Theory]
    [InlineData("administrador", "cadastro_obrigatorio")]
    [InlineData("fator", "segundo_fator")]
    [InlineData("recuperacao", "recuperacao")]
    public async Task PasswordSignIn_DoesNotOpenAFullSessionWhenThePolicyChangesBeforeTheWrite(
        string change,
        string expectedStage)
    {
        var interception = new SessionOpeningInterception();
        await using var host = new RegistrationHost(
            database.ApplicationConnectionString, Settings(), configureServices: interception.Register);
        using var owner = host.CreateBrowser();
        using var browser = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);

        if (change == "fator")
        {
            await owner.TrySignInAsync(email);
            await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        }

        interception.BeforeOpening = change switch
        {
            "administrador" => () => PromoteAsync(database, email),
            "fator" => () => owner.ConfirmTotpAsync(host),
            _ => () => RecoverAsync(database, email)
        };

        Assert.Equal(expectedStage, await browser.StageAsync(email));
        Assert.Equal(HttpStatusCode.Unauthorized, await browser.SessionStatusAsync());
        await using var context = database.CreateAdministrativeContext();
        var accountId = await context.Users.Where(user => user.Email == email)
            .Select(user => user.Id)
            .SingleAsync(Cancellation);
        Assert.Equal(
            change == "fator" ? 1 : 0,
            await context.Sessions.CountAsync(session => session.AccountId == accountId, Cancellation));
    }

    [Fact]
    public async Task Lockout_CountsConcurrentFailuresAcrossMethodsAndRenewedChallenges()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, secret, codes) = await EnrolledAsync(host, owner);
        var browsers = Enumerable.Range(0, 8).Select(_ => host.CreateBrowser()).ToArray();

        try
        {
            foreach (var browser in browsers[..3])
            {
                await browser.StageAsync(email);
                Assert.Equal(
                    HttpStatusCode.Unauthorized,
                    await browser.PostStatusAsync($"{MfaHarness.Pending}/totp", new { codigo = WrongCode(host, secret) }));
            }

            foreach (var browser in browsers[3..])
            {
                await browser.StageAsync(email);
            }

            Assert.Equal(3, (await AttemptsAsync(email)).Failures);
            var wrong = WrongCode(host, secret);
            var results = await Task.WhenAll(
                browsers[3].PostStatusAsync($"{MfaHarness.Pending}/totp", new { codigo = wrong }),
                browsers[4].PostStatusAsync($"{MfaHarness.Pending}/codigo-recuperacao", new { codigo = "invalido" }),
                browsers[5].PostStatusAsync($"{MfaHarness.Pending}/totp", new { codigo = wrong }),
                browsers[6].PostStatusAsync($"{MfaHarness.Pending}/codigo-recuperacao", new { codigo = "invalido" }));

            Assert.All(results, status => Assert.Equal(HttpStatusCode.Unauthorized, status));
            var attempts = await AttemptsAsync(email);
            Assert.Equal(5, attempts.Failures);
            Assert.NotNull(attempts.LockedUntil);
            Assert.Equal(
                HttpStatusCode.Unauthorized,
                await browsers[7].PostStatusAsync($"{MfaHarness.Pending}/codigo-recuperacao", new { codigo = codes[0] }));
            await using var context = database.CreateAdministrativeContext();
            var accountId = await context.Users.Where(user => user.Email == email)
                .Select(user => user.Id)
                .SingleAsync(Cancellation);
            Assert.Equal(10, await context.RecoveryCodes.CountAsync(code => code.AccountId == accountId, Cancellation));
        }
        finally
        {
            foreach (var browser in browsers)
            {
                browser.Dispose();
            }
        }
    }

    [Fact]
    public async Task RefusalsBeforeTheUseCase_AreAudited()
    {
        await using var host = Start();
        using var browser = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await RecoverAsync(database, email);
        await browser.StageAsync(email);
        var used = await RefusalsAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        var enrollment = await RefusalsAsync(MfaAuditAction.TotpAdded);
        host.Clock.Advance(MfaChallenge.PendingLifetime);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{MfaHarness.Pending}/recuperacao-operacional", new { autorizacao = "invalida" }));
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{Enrollment}/totp/confirmacao", new { codigo = "123456" }));

        Assert.Equal(used + 1, await RefusalsAsync(MfaAuditAction.RecoveryAuthorizationUsed));
        Assert.Equal(enrollment + 1, await RefusalsAsync(MfaAuditAction.TotpAdded));
    }

    [Fact]
    public async Task UnavailableEncryptionKey_AuditsTheEnrollmentRefusal()
    {
        var settings = Settings();
        settings.Remove("Mfa:EncryptionKey");
        await using var host = new RegistrationHost(database.ApplicationConnectionString, settings);
        using var browser = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await PromoteAsync(database, email);
        await browser.StageAsync(email);
        var refusals = await RefusalsAsync(MfaAuditAction.TotpAdded);

        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            await browser.PostStatusAsync($"{Enrollment}/totp/confirmacao", new { codigo = "123456" }));

        Assert.Equal(refusals + 1, await RefusalsAsync(MfaAuditAction.TotpAdded));
    }

    [Fact]
    public async Task MissingFactor_AnswersNotFoundWithProblemDetails()
    {
        await using var host = Start();
        using var browser = host.CreateBrowser();
        await EnrolledAsync(host, browser);
        await browser.ReauthenticateAsync("remover_passkey", secret: RegistrationHost.Secret);

        using var response = await browser.SendAsync(
            HttpMethod.Delete, $"{Factors}/passkeys/!!", antiforgery: await browser.AntiforgeryAsync());

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains("\"status\":404", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RefusedRecoveries_AreAudited()
    {
        await using var host = Start();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        var started = await RefusalsAsync(MfaAuditAction.RecoveryStarted);
        var used = await RefusalsAsync(MfaAuditAction.RecoveryAuthorizationUsed);

        Assert.Equal(1, (await RecoverAsync(database, NewEmail())).Exit);
        await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{MfaHarness.Pending}/recuperacao-operacional", new { autorizacao = "invalida" }));

        Assert.Equal(started + 1, await RefusalsAsync(MfaAuditAction.RecoveryStarted));
        Assert.Equal(used + 1, await RefusalsAsync(MfaAuditAction.RecoveryAuthorizationUsed));
    }

    [Fact]
    public async Task Cleanup_RemovesExpiredChallengesAbandonedEnrollmentsAndOldAuditEvents()
    {
        await using var host = Start();
        using var browser = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await PromoteAsync(database, email);
        await browser.StageAsync(email);
        await browser.PostJsonAsync($"{Enrollment}/totp");
        await using var scope = host.Services.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<IMfaStore>();
        var accountId = (await store.FindAccountByEmailAsync(email, Cancellation))!.AccountId;
        var now = host.Clock.GetUtcNow();
        var old = Guid.CreateVersion7();
        var recent = Guid.CreateVersion7();
        await store.RecordAsync([Event(old, now.AddDays(-366))], Cancellation);
        await store.RecordAsync([Event(recent, now.AddDays(-364))], Cancellation);

        await store.DeleteExpiredAsync(now.AddDays(1), Cancellation);

        await using var context = database.CreateAdministrativeContext();
        Assert.False(await context.MfaChallenges.AnyAsync(found => found.AccountId == accountId, Cancellation));
        Assert.False(await context.TotpFactors.AnyAsync(factor => factor.AccountId == accountId, Cancellation));
        Assert.False(await context.MfaAuditEvents.AnyAsync(found => found.Id == old, Cancellation));
        Assert.True(await context.MfaAuditEvents.AnyAsync(found => found.Id == recent, Cancellation));
    }

    [Fact]
    public async Task Passkey_RefusesAnExpiredOperation()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var browser = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await browser.TrySignInAsync(email);
        await browser.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        var options = await browser.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        host.Clock.Advance(TimeSpan.FromMinutes(6));

        Assert.Equal(
            HttpStatusCode.BadRequest,
            await browser.PostStatusAsync(
                $"{Enrollment}/passkey", new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" }));
    }

    private static MfaAuditEvent Event(Guid id, DateTimeOffset occurredAt) =>
        new(id, occurredAt, MfaAuditAction.TotpAdded, MfaAuditResult.Applied, Guid.CreateVersion7());

    private static PasskeyData Passkey() =>
        new([1], [1], DateTimeOffset.UnixEpoch, 0, [], true, false, false, [1], [1], null);

    private async Task<int> RefusalsAsync(
        MfaAuditAction action,
        MfaAuditResult result = MfaAuditResult.Refused)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.MfaAuditEvents.CountAsync(
            found => found.Action == action && found.Result == result, Cancellation);
    }

    private async Task<(Guid AccountId, byte[] SessionHash)> SessionAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();
        var accountId = await context.Users.Where(user => user.Email == email)
            .Select(user => user.Id)
            .SingleAsync(Cancellation);
        var session = await context.Sessions.AsNoTracking()
            .SingleAsync(found => found.AccountId == accountId, Cancellation);

        return (accountId, session.TokenHash);
    }

    private async Task RotateStampAsync(Guid accountId)
    {
        await using var context = database.CreateAdministrativeContext();
        var stamp = Guid.NewGuid().ToString("N");
        await context.Users.Where(user => user.Id == accountId).ExecuteUpdateAsync(
            setters => setters.SetProperty(user => user.SecurityStamp, stamp), Cancellation);
    }

    private async Task LockAsync(RegistrationHost host, string email)
    {
        await using var context = database.CreateAdministrativeContext();
        DateTimeOffset? until = host.Clock.GetUtcNow().AddMinutes(15);
        await context.Users.Where(user => user.Email == email).ExecuteUpdateAsync(
            setters => setters
                .SetProperty(user => user.AccessFailedCount, 5)
                .SetProperty(user => user.LockoutEnd, until),
            Cancellation);
    }

    private async Task<(int Failures, DateTimeOffset? LockedUntil)> AttemptsAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();
        var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);

        return (account.AccessFailedCount, account.LockoutEnd);
    }

    private sealed class SessionOpeningInterception
    {
        public Func<Task>? BeforeOpening { get; set; }

        public void Register(IServiceCollection services)
        {
            var inner = services.Single(service => service.ServiceType == typeof(ISignInStore)).ImplementationType!;
            services.AddScoped<ISignInStore>(provider => new InterceptedSignInStore(
                (ISignInStore)ActivatorUtilities.CreateInstance(provider, inner), this));
        }
    }

    private sealed class InterceptedSignInStore(ISignInStore inner, SessionOpeningInterception interception)
        : ISignInStore
    {
        public Task<SignInCandidate?> FindAsync(string email, CancellationToken cancellationToken) =>
            inner.FindAsync(email, cancellationToken);

        public Task<bool> TryReserveAttemptAsync(
            Guid accountId,
            DateTimeOffset now,
            CancellationToken cancellationToken) =>
            inner.TryReserveAttemptAsync(accountId, now, cancellationToken);

        public async Task<SessionOpeningResult> TryOpenSessionAsync(
            SessionOpening opening,
            CancellationToken cancellationToken)
        {
            if (interception.BeforeOpening is { } change)
            {
                interception.BeforeOpening = null;
                await change();
            }

            return await inner.TryOpenSessionAsync(opening, cancellationToken);
        }

        public Task<bool> TryOpenPendingAsync(PendingOpening opening, CancellationToken cancellationToken) =>
            inner.TryOpenPendingAsync(opening, cancellationToken);
    }
}
