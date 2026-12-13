using System.Net;
using System.Security.Cryptography;
using System.Text;
using Identity.Api.Commands;
using Identity.Application.Accounts;
using Identity.Domain.Accounts;
using Identity.Domain.Organizations;
using Identity.Domain.Registrations;
using Identity.Domain.Security;
using Identity.Infrastructure.Accounts;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class RegistrationFlowTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    [Fact]
    public async Task Register_NewEmail_SendsLinkAndStoresOnlyTheTokenHash()
    {
        await using var host = Host();

        var token = await host.RequestTokenAsync("new@example.com");

        var message = Assert.Single(host.Mail.For("new@example.com"));
        Assert.Contains($"{ApiFactory.PublicOrigin}/confirmar-email#token={token}", message.Body, StringComparison.Ordinal);
        var pending = await PendingAsync("new@example.com");
        Assert.NotNull(pending);
        Assert.Equal(PendingRegistrationKind.Registration, pending.Kind);
        Assert.Equal(SHA256.HashData(Encoding.ASCII.GetBytes(token)), pending.TokenHash);
        Assert.Equal(TimeSpan.FromHours(24), pending.ExpiresAt - pending.CreatedAt);
        Assert.Null(await AccountAsync("new@example.com"));
    }

    [Fact]
    public async Task Register_AnyState_AnswersIdenticallyWithoutHashingOrWaitingForDelivery()
    {
        await using var host = Host();
        await host.RequestTokenAsync("pending.state@example.com");
        await InviteAsync(host, "invited.state@example.com");
        await CreateActiveAsync(host, "active.state@example.com");
        for (var attempt = 0; attempt < 3; attempt++)
        {
            await host.RequestTokenAsync("limited.state@example.com");
        }

        var hashes = host.Hasher.Hashes;
        var release = new TaskCompletionSource();
        host.Mail.Gate = release.Task;
        List<string> answers = [];

        foreach (var email in new[]
        {
            "fresh.state@example.com", "pending.state@example.com", "invited.state@example.com",
            "active.state@example.com", "limited.state@example.com"
        })
        {
            using var response = await host.RegisterAsync(email);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            answers.Add(await RegistrationHost.FingerprintAsync(response));
        }

        release.SetResult();
        Assert.Single(answers.Distinct());
        Assert.Equal(hashes, host.Hasher.Hashes);
    }

    [Fact]
    public async Task Register_ActiveAccount_SendsNoticeWithoutToken()
    {
        await using var host = Host();
        await CreateActiveAsync(host, "owner@example.com");

        using var response = await host.RegisterAsync("OWNER@example.com");
        await host.SettleAsync();

        var notice = host.Mail.For("owner@example.com")[^1];
        Assert.DoesNotContain("token", notice.Body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http", notice.Body, StringComparison.OrdinalIgnoreCase);
        Assert.Null(await PendingAsync("owner@example.com"));
    }

    [Fact]
    public async Task Register_OverTheRecipientLimit_SuppressesDeliveryAndKeepsTheLastToken()
    {
        await using var host = Host();
        await host.RequestTokenAsync("burst@example.com");
        await host.RequestTokenAsync("burst@example.com");
        var last = await host.RequestTokenAsync("burst@example.com");

        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var response = await host.RegisterAsync("Burst@example.com");
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        await host.SettleAsync();

        Assert.Equal(3, host.Mail.For("burst@example.com").Count);
        using var confirmation = await host.ConfirmAsync(last);
        Assert.Equal(HttpStatusCode.NoContent, confirmation.StatusCode);
    }

    [Fact]
    public async Task Confirm_ValidToken_CreatesActiveAccountWithoutAdministration()
    {
        await using var host = Host();
        var token = await host.RequestTokenAsync("confirmed@example.com");

        using var response = await host.ConfirmAsync(token);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        var account = await AccountAsync("confirmed@example.com");
        Assert.NotNull(account);
        Assert.Equal(AccountStatus.Active, account.Status);
        Assert.True(account.EmailConfirmed);
        var membership = await MembershipAsync(account.Id);
        Assert.Equal(Organization.DefaultId, membership.OrganizationId);
        Assert.False(membership.IsAdministrator);
        Assert.Null(await PendingAsync("confirmed@example.com"));
    }

    [Fact]
    public async Task Confirm_AnyInvalidToken_ReturnsTheSameErrorWithoutHashing()
    {
        await using var host = Host();
        var used = await host.RequestTokenAsync("used@example.com");
        using (var first = await host.ConfirmAsync(used))
        {
            Assert.Equal(HttpStatusCode.NoContent, first.StatusCode);
        }

        var replaced = await host.RequestTokenAsync("replaced@example.com");
        await host.RequestTokenAsync("replaced@example.com");
        var deleted = await host.RequestTokenAsync("deleted@example.com");
        await DeletePendingAsync("deleted@example.com");
        var taken = await host.RequestTokenAsync("taken@example.com");
        await CreatePendingAccountAsync(host, "taken@example.com");
        var expired = await host.RequestTokenAsync("expired@example.com");
        host.Clock.Advance(PendingRegistration.RegistrationLifetime + TimeSpan.FromSeconds(1));
        var hashes = host.Hasher.Hashes;
        string?[] tokens =
        [
            null, string.Empty, OpaqueToken.Generate(), used[..42], used + "A", used[..42] + "+",
            used[..42] + "/", used[..42] + "=", used, replaced, deleted, taken, expired
        ];
        List<string> answers = [];

        foreach (var token in tokens)
        {
            using var response = await host.ConfirmAsync(token);
            Assert.Equal(["link_invalido_ou_vencido"], await RegistrationHost.CodesAsync(response));
            answers.Add(await RegistrationHost.FingerprintAsync(response));
        }

        Assert.Single(answers.Distinct());
        Assert.Equal(hashes, host.Hasher.Hashes);
        Assert.Null(await AccountAsync("expired@example.com"));
        Assert.Null(await AccountAsync("replaced@example.com"));
        Assert.Null(await AccountAsync("deleted@example.com"));
    }

    [Theory]
    [InlineData("curta", "Ab!", "senha_curta")]
    [InlineData("maiuscula", "zq!wxrtk", "senha_sem_maiuscula")]
    [InlineData("comum", "Password@123", "senha_comum")]
    [InlineData("vazia", null, "senha_obrigatoria")]
    public async Task Confirm_RefusedSecret_ReturnsTheCodeAndKeepsTheToken(string name, string? candidate, string code)
    {
        await using var host = Host();
        var token = await host.RequestTokenAsync($"rule.{name}@example.com");

        using var refused = await host.ConfirmAsync(token, candidate);
        using var accepted = await host.ConfirmAsync(token);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains(code, await RegistrationHost.CodesAsync(refused));
        Assert.Equal(HttpStatusCode.NoContent, accepted.StatusCode);
    }

    [Fact]
    public async Task Confirm_MalformedSecretText_HasItsOwnCode()
    {
        await using var host = Host();
        var token = await host.RequestTokenAsync("malformed@example.com");
        using var content = new StringContent(
            $$"""{"token":"{{token}}","senha":"Zq!wxrtk\ud800"}""",
            Encoding.UTF8,
            "application/json");

        using var response = await host.Client.PostAsync(
            RegistrationHost.ConfirmationPath,
            content,
            TestContext.Current.CancellationToken);

        Assert.Equal(["senha_mal_formada"], await RegistrationHost.CodesAsync(response));
        Assert.NotNull(await PendingAsync("malformed@example.com"));
    }

    [Fact]
    public async Task Confirm_ExtraFields_HaveNoEffect()
    {
        await using var host = Host();
        var token = await host.RequestTokenAsync("extra@example.com");
        var forged = Guid.NewGuid();
        using var content = new StringContent(
            $$"""
            {"token":"{{token}}","senha":"{{RegistrationHost.Secret}}","isAdmin":true,"isAdministrator":true,
             "organizationId":"{{forged}}","personId":"{{forged}}","id":"{{forged}}",
             "email":"intruder@example.com","emailConfirmed":false,"status":2,"kind":1}
            """,
            Encoding.UTF8,
            "application/json");

        using var response = await host.Client.PostAsync(
            RegistrationHost.ConfirmationPath,
            content,
            TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Null(await AccountAsync("intruder@example.com"));
        var account = await AccountAsync("extra@example.com");
        Assert.NotNull(account);
        Assert.NotEqual(forged, account.Id);
        Assert.NotEqual(forged, account.PersonId);
        Assert.True(account.EmailConfirmed);
        var membership = await MembershipAsync(account.Id);
        Assert.Equal(Organization.DefaultId, membership.OrganizationId);
        Assert.False(membership.IsAdministrator);
    }

    [Fact]
    public async Task Invite_SendsLinkWithoutPrintingItAndAcceptanceCreatesAdministrator()
    {
        await using var host = Host();

        var (code, output) = await InviteAsync(host, "admin@example.com");

        Assert.Equal(InvitationCommand.Success, code);
        Assert.Equal("convite enviado", output);
        var token = RegistrationHost.TokenIn(Assert.Single(host.Mail.For("admin@example.com")).Body);
        var pending = await PendingAsync("admin@example.com");
        Assert.Equal(TimeSpan.FromHours(72), pending!.ExpiresAt - pending.CreatedAt);
        using var response = await host.ConfirmAsync(token);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var account = await AccountAsync("admin@example.com");
        Assert.True((await MembershipAsync(account!.Id)).IsAdministrator);

        var (refusedCode, refused) = await InviteAsync(host, "Admin@example.com");
        Assert.Equal(InvitationCommand.Failure, refusedCode);
        Assert.Equal("conta_existente", refused);
        Assert.Equal("email_invalido", (await InviteAsync(host, "a@x.com, b@y.com")).Output);
    }

    [Fact]
    public async Task Register_OverPendingInvitation_ChangesNothing()
    {
        await using var host = Host();
        await InviteAsync(host, "keep@example.com");
        var invitation = RegistrationHost.TokenIn(host.Mail.For("keep@example.com")[0].Body);
        var before = await PendingAsync("keep@example.com");

        using var response = await host.RegisterAsync("keep@example.com");
        await host.SettleAsync();

        Assert.Single(host.Mail.For("keep@example.com"));
        var after = await PendingAsync("keep@example.com");
        Assert.Equal(before!.TokenHash, after!.TokenHash);
        Assert.Equal(PendingRegistrationKind.Invitation, after.Kind);
        using var confirmation = await host.ConfirmAsync(invitation);
        Assert.Equal(HttpStatusCode.NoContent, confirmation.StatusCode);
    }

    [Fact]
    public async Task Invite_ReplacesPendingRegistration()
    {
        await using var host = Host();
        var registration = await host.RequestTokenAsync("promoted@example.com");
        await InviteAsync(host, "promoted@example.com");
        var invitation = RegistrationHost.TokenIn(host.Mail.For("promoted@example.com")[^1].Body);

        using var old = await host.ConfirmAsync(registration);
        using var current = await host.ConfirmAsync(invitation);

        Assert.Equal(HttpStatusCode.BadRequest, old.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, current.StatusCode);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Confirm_SimultaneousAttempts_CreateOneAccount(bool invited)
    {
        await using var host = Host(new()
        {
            ["Hashing:MaximumConcurrency"] = "16",
            ["Hashing:MaximumWaitMilliseconds"] = "10000"
        });
        var email = $"race.{invited}@example.com";
        if (invited)
        {
            await InviteAsync(host, email);
        }
        else
        {
            await host.RequestTokenAsync(email);
        }

        var token = RegistrationHost.TokenIn(host.Mail.For(email)[0].Body);

        var responses = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => host.ConfirmAsync(token)));

        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.NoContent);
        foreach (var response in responses.Where(response => response.StatusCode != HttpStatusCode.NoContent))
        {
            Assert.Equal(["link_invalido_ou_vencido"], await RegistrationHost.CodesAsync(response));
        }

        var account = await AccountAsync(email);
        Assert.Equal(invited, (await MembershipAsync(account!.Id)).IsAdministrator);
    }

    [Fact]
    public async Task Register_ForgedHostHeaders_DoNotChangeTheLink()
    {
        await using var host = Host(new() { ["AllowedHosts"] = "*" });
        using var request = new HttpRequestMessage(HttpMethod.Post, RegistrationHost.RegistrationPath)
        {
            Content = new StringContent("""{"email":"forged@example.com"}""", Encoding.UTF8, "application/json")
        };
        request.Headers.Host = "evil.example";
        request.Headers.Add("X-Forwarded-Host", "evil.example");
        request.Headers.Add("X-Forwarded-Proto", "http");

        using var response = await host.Client.SendAsync(request, TestContext.Current.CancellationToken);
        await host.SettleAsync();

        var body = Assert.Single(host.Mail.For("forged@example.com")).Body;
        Assert.Contains($"{ApiFactory.PublicOrigin}/confirmar-email#token=", body, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Cleanup_RemovesExpiredRequests()
    {
        await using var host = Host(new() { ["Registration:CleanupIntervalMilliseconds"] = "50" });
        await host.RequestTokenAsync("stale@example.com");
        Assert.NotNull(await PendingAsync("stale@example.com"));

        host.Clock.Advance(PendingRegistration.RegistrationLifetime + TimeSpan.FromSeconds(1));

        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        while (await PendingAsync("stale@example.com") is not null)
        {
            await Task.Delay(50, limit.Token);
        }
    }

    [Fact]
    public async Task FullFlow_AtTraceLevel_LogsNoPersonalDataOrToken()
    {
        await using var host = Host();
        var token = await host.RequestTokenAsync("discreet.person@example.com");
        using var response = await host.ConfirmAsync(token);
        using var again = await host.ConfirmAsync(token);
        using var notice = await host.RegisterAsync("discreet.person@example.com");
        await host.SettleAsync();

        string[] forbidden =
        [
            "discreet.person", token, RegistrationHost.Secret, "confirmar-email",
            database.ApplicationConnectionString, database.LoginName
        ];
        Assert.NotEmpty(host.Logs);
        Assert.All(host.Logs, entry => Assert.All(forbidden, value =>
            Assert.DoesNotContain(value, entry, StringComparison.OrdinalIgnoreCase)));
    }

    private RegistrationHost Host(Dictionary<string, string>? settings = null) =>
        new(database.ApplicationConnectionString, settings);

    private static async Task<(int Code, string Output)> InviteAsync(RegistrationHost host, string email)
    {
        using var output = new StringWriter();
        var code = await InvitationCommand.InviteAsync(
            host.Services,
            email,
            output,
            TestContext.Current.CancellationToken);

        return (code, output.ToString().Trim());
    }

    private static async Task CreateActiveAsync(RegistrationHost host, string email)
    {
        var token = await host.RequestTokenAsync(email);
        using var response = await host.ConfirmAsync(token);
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    private static async Task CreatePendingAccountAsync(RegistrationHost host, string email)
    {
        await using var scope = host.Services.CreateAsyncScope();
        var creator = scope.ServiceProvider.GetRequiredService<IAccountCreator>();
        var result = await creator.CreateAsync(email, RegistrationHost.Secret, TestContext.Current.CancellationToken);
        Assert.True(result.Succeeded);
    }

    private async Task<PendingRegistration?> PendingAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();
        var normalized = PendingRegistration.Normalize(email);

        return await context.PendingRegistrations.AsNoTracking().SingleOrDefaultAsync(
            pending => pending.NormalizedEmail == normalized,
            TestContext.Current.CancellationToken);
    }

    private async Task DeletePendingAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();
        var normalized = PendingRegistration.Normalize(email);

        await context.PendingRegistrations
            .Where(pending => pending.NormalizedEmail == normalized)
            .ExecuteDeleteAsync(TestContext.Current.CancellationToken);
    }

    private async Task<Account?> AccountAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();
        var normalized = PendingRegistration.Normalize(email);

        return await context.Users.AsNoTracking().SingleOrDefaultAsync(
            account => account.NormalizedEmail == normalized,
            TestContext.Current.CancellationToken);
    }

    private async Task<OrganizationMembership> MembershipAsync(Guid accountId)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.Memberships.AsNoTracking().SingleAsync(
            membership => membership.AccountId == accountId,
            TestContext.Current.CancellationToken);
    }
}
