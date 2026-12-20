using System.Net;
using Identity.Domain.Mfa;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using static Identity.IntegrationTests.MfaHarness;
using IMfaStore = Identity.Application.Mfa.IMfaStore;

namespace Identity.IntegrationTests;

public sealed class MfaAuditTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>, IAsyncLifetime
{
    private HashSet<Guid> _known = [];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        await using var context = database.CreateAdministrativeContext();
        _known = [.. await context.MfaAuditEvents.Select(found => found.Id).ToListAsync(Cancellation)];
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;

    private RegistrationHost Start() => new(database.ApplicationConnectionString, Settings());

    [Fact]
    public async Task TotpEnrollment_LinksStartAndOutcomeAcrossRequests()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();

        await EnrolledAsync(host, owner);

        var trail = await TrailAsync(MfaAuditAction.TotpAdded);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Applied], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        Assert.All(trail, found => Assert.Null(found.RecoveryId));
    }

    [Fact]
    public async Task TotpEnrollment_WithAWrongCodeKeepsTheOriginalCorrelationAndNeverReportsSuccess()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        var (secret, opening) = await owner.StartTotpAsync();

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await owner.PostStatusAsync($"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = WrongCode(host, secret) }));

        var trail = await TrailAsync(MfaAuditAction.TotpAdded);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.AttemptRefused], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        Assert.DoesNotContain(trail, found => found.Result == MfaAuditResult.Applied);
    }

    [Fact]
    public async Task EachOperationGetsItsOwnCorrelation()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);

        await owner.PostStatusAsync($"{Enrollment}/totp");
        await owner.PostStatusAsync($"{Enrollment}/totp");

        var trail = await TrailAsync(MfaAuditAction.TotpAdded);
        var started = trail.Where(found => found.Result == MfaAuditResult.Started).ToList();
        Assert.Equal(2, started.Count);
        Assert.Equal(2, started.Select(found => found.CorrelationId).Distinct().Count());
        var refused = Assert.Single(trail, found => found.Result == MfaAuditResult.Refused);
        Assert.Contains(started, begin => begin.CorrelationId == refused.CorrelationId);
    }

    [Fact]
    public async Task TotpRemovalAndRegeneration_RecordStartAndOutcomeWithTheSameCorrelation()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (_, secret, _) = await EnrolledAsync(host, owner);

        await owner.ReauthenticateAsync("regenerar_codigos", code: NextCode(host, secret));
        await owner.PostJsonAsync($"{Factors}/codigos-recuperacao");
        await owner.ReauthenticateAsync("remover_totp", code: NextCode(host, secret));
        Assert.Equal(HttpStatusCode.NoContent, await owner.DeleteStatusAsync($"{Factors}/totp"));

        foreach (var action in new[] { MfaAuditAction.RecoveryCodesRegenerated, MfaAuditAction.TotpRemoved })
        {
            var trail = await TrailAsync(action);
            Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Applied], trail.Select(found => found.Result));
            Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        }
    }

    [Fact]
    public async Task RefusalWithoutReauthentication_RecordsItsOwnStartAndOutcome()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        await EnrolledAsync(host, owner);

        Assert.Equal(HttpStatusCode.Forbidden, await owner.DeleteStatusAsync($"{Factors}/totp"));

        var trail = await TrailAsync(MfaAuditAction.TotpRemoved);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Refused], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
    }

    [Fact]
    public async Task OperationalRecovery_LinksEmissionUseAndCompletion()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);

        var (exit, authorization) = await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        await browser.PostJsonAsync($"{Pending}/recuperacao-operacional", new { autorizacao = authorization });
        await browser.ConfirmTotpAsync(host);

        Assert.Equal(0, exit);
        var emission = await TrailAsync(MfaAuditAction.RecoveryStarted);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Applied], emission.Select(found => found.Result));
        var recovery = Assert.Single(emission.Select(found => found.CorrelationId).Distinct());
        var use = await TrailAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Applied], use.Select(found => found.Result));
        Assert.All(use, found => Assert.Equal(recovery, found.RecoveryId));
        Assert.Single(use.Select(found => found.CorrelationId).Distinct());
        var completion = await TrailAsync(MfaAuditAction.RecoveryCompleted);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Applied], completion.Select(found => found.Result));
        Assert.All(completion, found => Assert.Equal(recovery, found.RecoveryId));
        var added = (await TrailAsync(MfaAuditAction.TotpAdded)).Where(found => found.RecoveryId == recovery).ToList();
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Applied], added.Select(found => found.Result));
    }

    [Fact]
    public async Task OperationalRecovery_ForAnUnknownAccountRecordsAStartAndARefusal()
    {
        var (exit, _) = await RecoverAsync(database, NewEmail());

        Assert.Equal(1, exit);
        var trail = await TrailAsync(MfaAuditAction.RecoveryStarted);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Refused], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
    }

    [Fact]
    public async Task Trail_HoldsOnlyOpaqueIdentifiersTimesAndOutcomes()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, secret, codes) = await EnrolledAsync(host, owner);
        await RecoverAsync(database, email);

        var allowed = new[] { typeof(Guid), typeof(Guid?), typeof(DateTimeOffset), typeof(MfaAuditAction), typeof(MfaAuditResult) };
        var properties = typeof(MfaAuditEvent).GetProperties();
        Assert.All(properties, property => Assert.Contains(property.PropertyType, allowed));
        Assert.DoesNotContain(
            host.Logs,
            entry => entry.Contains(secret, StringComparison.Ordinal)
                || codes.Any(code => entry.Contains(code, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task PasskeyEnrollmentAndRemoval_RecordStartAndOutcomeWithTheSameCorrelation()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = await RegisterPasskeyAsync(host, owner, authenticator);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        var options = await browser.PostJsonAsync($"{Pending}/passkey/opcoes");
        await browser.PostStatusAsync($"{Pending}/passkey", new { cerimonia = options.Opening(), credencial = authenticator.SignIn(options) });
        var proof = await browser.PostJsonAsync($"{Factors}/reautenticacao/passkey/opcoes", new { operacao = "remover_passkey" });
        await browser.PostStatusAsync(
            $"{Factors}/reautenticacao",
            new { operacao = "remover_passkey", cerimonia = proof.Opening(), credencial = authenticator.SignIn(proof) });

        Assert.Equal(
            HttpStatusCode.NoContent,
            await browser.DeleteStatusAsync($"{Factors}/passkeys/{authenticator.CredentialId}"));

        foreach (var action in new[] { MfaAuditAction.PasskeyAdded, MfaAuditAction.PasskeyRemoved })
        {
            var trail = await TrailAsync(action);
            Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Applied], trail.Select(found => found.Result));
            Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        }
    }

    [Fact]
    public async Task ExpiredPasskeyCeremony_RefusesUnderTheCorrelationOfItsStart()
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

        var trail = await TrailAsync(MfaAuditAction.PasskeyAdded);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Refused], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
    }

    [Fact]
    public async Task SimultaneousRemovals_OfTheSameAccountKeepSeparateCorrelationsAndOneOutcomeEach()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (_, secret, _) = await EnrolledAsync(host, owner);
        await owner.ReauthenticateAsync("remover_totp", code: NextCode(host, secret));

        var statuses = await Task.WhenAll(
            owner.DeleteStatusAsync($"{Factors}/totp"),
            owner.DeleteStatusAsync($"{Factors}/totp"));

        Assert.Contains(HttpStatusCode.NoContent, statuses);
        var trail = await TrailAsync(MfaAuditAction.TotpRemoved);
        var operations = trail.GroupBy(found => found.CorrelationId).ToList();
        Assert.Equal(2, operations.Count);
        Assert.All(
            operations,
            operation =>
            {
                Assert.Single(operation, found => found.Result == MfaAuditResult.Started);
                Assert.Single(operation, found => found.Result != MfaAuditResult.Started);
            });
        Assert.Single(trail, found => found.Result == MfaAuditResult.Applied);
        Assert.Single(trail, found => found.Result == MfaAuditResult.Refused);
    }

    [Fact]
    public async Task ConfirmationThatMissedTheEnrollment_IsRefusedUnderItsOwnCorrelation()
    {
        var faults = new MfaFaults();
        await using var host = new RegistrationHost(
            database.ApplicationConnectionString, Settings(), configureServices: FaultyMfaStore.Install(faults));
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        var (secret, opening) = await owner.StartTotpAsync();
        faults.HiddenTotpReads = 1;

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await owner.PostStatusAsync($"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = CodeFor(host, secret) }));

        var trail = await TrailAsync(MfaAuditAction.TotpAdded);
        Assert.DoesNotContain(trail, found => found.Result == MfaAuditResult.Applied);
        var operations = trail.GroupBy(found => found.CorrelationId).ToList();
        Assert.Equal(2, operations.Count);
        Assert.Contains(
            operations,
            operation => operation.Select(found => found.Result).SequenceEqual([MfaAuditResult.Started, MfaAuditResult.Refused]));
        await using var context = database.CreateAdministrativeContext();
        var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);
        Assert.Null((await context.TotpFactors.AsNoTracking().SingleAsync(found => found.AccountId == account.Id, Cancellation)).ConfirmedAt);
    }

    [Fact]
    public async Task FailureAfterTheStart_RollsBackAndKeepsOnlyTheRefusalUnderTheOriginalCorrelation()
    {
        var faults = new MfaFaults { FailTotpReplacement = true };
        await using var host = new RegistrationHost(
            database.ApplicationConnectionString, Settings(), configureServices: FaultyMfaStore.Install(faults));
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);

        Assert.Equal(HttpStatusCode.InternalServerError, await owner.PostStatusAsync($"{Enrollment}/totp"));

        var trail = await TrailAsync(MfaAuditAction.TotpAdded);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Refused], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        await using (var context = database.CreateAdministrativeContext())
        {
            var account = await context.Users.AsNoTracking().SingleAsync(user => user.Email == email, Cancellation);
            Assert.False(await context.TotpFactors.AnyAsync(found => found.AccountId == account.Id, Cancellation));
        }

        faults.FailTotpReplacement = false;
        Assert.Equal(HttpStatusCode.OK, await owner.PostStatusAsync($"{Enrollment}/totp"));
    }

    [Fact]
    public async Task PasskeyFailureAfterTheStart_RollsBackWithoutASuccessEvent()
    {
        var faults = new MfaFaults { FailPasskeyAddition = true };
        await using var host = new RegistrationHost(
            database.ApplicationConnectionString, Settings(), configureServices: FaultyMfaStore.Install(faults));
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        var options = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");

        Assert.Equal(
            HttpStatusCode.InternalServerError,
            await owner.PostStatusAsync(
                $"{Enrollment}/passkey", new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" }));

        var trail = await TrailAsync(MfaAuditAction.PasskeyAdded);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Refused], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        await using var context = database.CreateAdministrativeContext();
        Assert.False(await context.Passkeys.AnyAsync(
            found => found.CredentialId == Base64UrlTextEncoder.Decode(authenticator.CredentialId), Cancellation));
    }

    [Fact]
    public async Task PasskeyRecovery_CarriesTheRecoveryLinkFromTheStartThroughTheRefusalAndTheOutcome()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (_, authorization) = await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        await browser.PostJsonAsync($"{Pending}/recuperacao-operacional", new { autorizacao = authorization });
        var options = await browser.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        host.Clock.Advance(TimeSpan.FromMinutes(6));
        await browser.PostStatusAsync(
            $"{Enrollment}/passkey", new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" });

        var recovery = Assert.Single((await TrailAsync(MfaAuditAction.RecoveryStarted)).Select(found => found.CorrelationId).Distinct());
        var trail = await TrailAsync(MfaAuditAction.PasskeyAdded);
        Assert.Equal([MfaAuditResult.Started, MfaAuditResult.Refused], trail.Select(found => found.Result));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        Assert.All(trail, found => Assert.Equal(recovery, found.RecoveryId));
    }

    [Fact]
    public async Task Trail_NeverHoldsTheAddressTheAuthorizationOrWebAuthnData()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = await RegisterPasskeyAsync(host, owner, authenticator);
        var (_, authorization) = await RecoverAsync(database, email);

        var events = new List<MfaAuditEvent>();
        foreach (var action in Enum.GetValues<MfaAuditAction>())
        {
            events.AddRange(await TrailAsync(action));
        }

        Assert.NotEmpty(events);
        var persisted = string.Join('\n', events.Select(found => System.Text.Json.JsonSerializer.Serialize(found)));
        var sensitive = new[] { email, authorization, authenticator.CredentialId, RegistrationHost.Secret };
        Assert.All(
            sensitive,
            value =>
            {
                Assert.DoesNotContain(value, persisted, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(host.Logs, entry => entry.Contains(value, StringComparison.OrdinalIgnoreCase));
            });
    }

    [Fact]
    public async Task TotpReplacedBeforeConfirmation_ClosesTheEarlierStartAndConfirmsTheLatest()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        await owner.PostJsonAsync($"{Enrollment}/totp");
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        var (secret, opening) = await owner.StartTotpAsync();

        Assert.Equal(
            HttpStatusCode.OK,
            await owner.PostStatusAsync($"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = CodeFor(host, secret) }));

        var operations = (await TrailAsync(MfaAuditAction.TotpAdded)).GroupBy(found => found.CorrelationId).ToList();
        Assert.Equal(2, operations.Count);
        Assert.Contains(operations, operation => Outcomes(operation).SequenceEqual([MfaAuditResult.Refused, MfaAuditResult.Started]));
        Assert.Contains(operations, operation => Outcomes(operation).SequenceEqual([MfaAuditResult.Applied, MfaAuditResult.Started]));
    }

    [Fact]
    public async Task PasskeyCeremonyReplacedBeforeConfirmation_ClosesTheEarlierStartAndConfirmsTheLatest()
    {
        await using var host = Start();
        using var authenticator = new SoftwareAuthenticator();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        await owner.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        var options = await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");

        Assert.Equal(
            HttpStatusCode.OK,
            await owner.PostStatusAsync(
                $"{Enrollment}/passkey", new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" }));

        var operations = (await TrailAsync(MfaAuditAction.PasskeyAdded)).GroupBy(found => found.CorrelationId).ToList();
        Assert.Equal(2, operations.Count);
        Assert.Contains(operations, operation => Outcomes(operation).SequenceEqual([MfaAuditResult.Refused, MfaAuditResult.Started]));
        Assert.Contains(operations, operation => Outcomes(operation).SequenceEqual([MfaAuditResult.Applied, MfaAuditResult.Started]));
    }

    [Fact]
    public async Task ExpiredTotpConfirmation_RefusesUnderTheCorrelationOfItsStart()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        var (secret, opening) = await owner.StartTotpAsync();
        host.Clock.Advance(TimeSpan.FromMinutes(11));

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await owner.PostStatusAsync($"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = CodeFor(host, secret) }));

        var trail = await TrailAsync(MfaAuditAction.TotpAdded);
        Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(trail));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
    }

    [Fact]
    public async Task ExpiredEnrollmentDuringRecovery_IsClosedByThePurgeUnderTheRecoveryLink()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        var (_, authorization) = await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        await browser.PostJsonAsync($"{Pending}/recuperacao-operacional", new { autorizacao = authorization });
        var (secret, opening) = await browser.StartTotpAsync();
        host.Clock.Advance(TimeSpan.FromMinutes(11));

        await browser.PostStatusAsync($"{Enrollment}/totp/confirmacao", new { cerimonia = opening, codigo = CodeFor(host, secret) });
        await using (var scope = host.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<IMfaStore>()
                .DeleteExpiredAsync(host.Clock.GetUtcNow(), Cancellation);
        }

        var recovery = Assert.Single((await TrailAsync(MfaAuditAction.RecoveryStarted)).Select(found => found.CorrelationId).Distinct());
        var trail = (await TrailAsync(MfaAuditAction.TotpAdded)).Where(found => found.RecoveryId == recovery).ToList();
        Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(trail));
        Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
    }

    [Fact]
    public async Task Purge_ClosesAbandonedEnrollmentsUnderTheirOwnCorrelation()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        await owner.PostJsonAsync($"{Enrollment}/totp");
        await owner.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        var mine = new Dictionary<MfaAuditAction, HashSet<Guid>>();

        foreach (var action in new[] { MfaAuditAction.TotpAdded, MfaAuditAction.PasskeyAdded })
        {
            mine[action] = [.. (await TrailAsync(action)).Select(found => found.CorrelationId)];
        }

        await using (var scope = host.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<IMfaStore>()
                .DeleteExpiredAsync(host.Clock.GetUtcNow().AddDays(1), Cancellation);
        }

        foreach (var action in new[] { MfaAuditAction.TotpAdded, MfaAuditAction.PasskeyAdded })
        {
            var trail = (await TrailAsync(action)).Where(found => mine[action].Contains(found.CorrelationId)).ToList();
            Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(trail));
            Assert.Single(trail.Select(found => found.CorrelationId).Distinct());
        }
    }

    [Fact]
    public async Task EnrollmentInvalidatedByAnotherOperation_IsClosedAsRefused()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var email = NewEmail();
        await host.CreateAccountAsync(email);
        await owner.TrySignInAsync(email);
        await owner.ReauthenticateAsync("adicionar_passkey", secret: RegistrationHost.Secret);
        await owner.PostJsonAsync($"{Enrollment}/passkey/opcoes");
        await owner.ReauthenticateAsync("adicionar_totp", secret: RegistrationHost.Secret);
        await owner.ConfirmTotpAsync(host);

        var passkey = await TrailAsync(MfaAuditAction.PasskeyAdded);
        Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(passkey));
        Assert.Single(passkey.Select(found => found.CorrelationId).Distinct());
        Assert.Contains(await TrailAsync(MfaAuditAction.TotpAdded), found => found.Result == MfaAuditResult.Applied);
    }

    [Fact]
    public async Task RecoveryAuthorizationRefusal_StaysLinkedToTheEmissionOfItsPendingSignIn()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{Pending}/recuperacao-operacional", new { autorizacao = "invalida" }));

        var emission = Assert.Single((await TrailAsync(MfaAuditAction.RecoveryStarted)).Select(found => found.CorrelationId).Distinct());
        var trail = await TrailAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(trail));
        Assert.All(trail, found => Assert.Equal(emission, found.RecoveryId));
    }

    [Fact]
    public async Task RecoveryAuthorizationOfAReplacedEmission_IsNeverLinkedToTheNewEmission()
    {
        await using var host = Start();
        using var owner = host.CreateBrowser();
        var (email, _, _) = await EnrolledAsync(host, owner);
        await RecoverAsync(database, email);
        using var browser = host.CreateBrowser();
        await browser.StageAsync(email);
        var (_, replacement) = await RecoverAsync(database, email);

        Assert.Equal(
            HttpStatusCode.Unauthorized,
            await browser.PostStatusAsync($"{Pending}/recuperacao-operacional", new { autorizacao = replacement }));

        var trail = await TrailAsync(MfaAuditAction.RecoveryAuthorizationUsed);
        Assert.Equal([MfaAuditResult.Refused, MfaAuditResult.Started], Outcomes(trail));
        Assert.All(trail, found => Assert.Null(found.RecoveryId));
        Assert.DoesNotContain(trail, found => found.Result == MfaAuditResult.Applied);
    }

    private static List<MfaAuditResult> Outcomes(IEnumerable<MfaAuditEvent> events) =>
        [.. events.Select(found => found.Result).Order()];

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
        await browser.PostJsonAsync(
            $"{Enrollment}/passkey",
            new { cerimonia = options.Opening(), credencial = authenticator.Register(options), nome = "Notebook" });

        return email;
    }

    private async Task<List<MfaAuditEvent>> TrailAsync(MfaAuditAction action)
    {
        await using var context = database.CreateAdministrativeContext();
        var events = context.MfaAuditEvents.AsNoTracking()
            .Where(found => found.Action == action)
            .AsEnumerable()
            .Where(found => !_known.Contains(found.Id))
            .ToList();

        return [.. events.OrderBy(found => found.OccurredAt).ThenBy(found => found.Result != MfaAuditResult.Started)];
    }
}
