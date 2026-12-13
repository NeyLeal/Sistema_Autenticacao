using System.Net;
using System.Net.Http.Json;
using Identity.Application.Accounts;
using Identity.Application.Email;
using Identity.Application.Recovery;
using Identity.Domain.Accounts;
using Identity.Infrastructure.Accounts;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class PasswordRecoveryTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private const string RecoveryPath = "/api/v1/contas/recuperacao";
    private const string ResetPath = "/api/v1/contas/redefinicao";
    private const string NewSecret = "Lanterna-Azul-Montanha";
    private const string ResetSubject = "Redefinição de senha";
    private const string NoticeSubject = "Sua senha foi alterada";

    [Fact]
    public async Task Recovery_AnswersTheSameAndOnlyWritesToActiveAccounts()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("active@example.com");
        await host.CreateAccountAsync("waiting@example.com");
        await host.CreateAccountAsync("blocked@example.com");
        await UpdateAsync("waiting@example.com", s => s.SetProperty(a => a.Status, AccountStatus.Pending));
        await UpdateAsync("blocked@example.com", s => s.SetProperty(
            a => a.LockoutEnd, host.Clock.GetUtcNow().AddMinutes(15)));
        var release = new TaskCompletionSource();
        host.Mail.Gate = release.Task;
        var fingerprints = new List<string>();

        foreach (var email in new[]
        {
            "active@example.com", "waiting@example.com", "blocked@example.com", "missing@example.com",
            "active@example.com", "active@example.com", "active@example.com"
        })
        {
            using var response = await RecoverAsync(host, email);
            Assert.True(response.Headers.CacheControl?.NoStore);
            fingerprints.Add(await RegistrationHost.FingerprintAsync(response));
        }

        release.SetResult();
        await SettleAsync(host);

        Assert.StartsWith("202", Assert.Single(fingerprints.Distinct()), StringComparison.Ordinal);
        Assert.Equal(3, Resets(host, "active@example.com").Count);
        Assert.Single(Resets(host, "blocked@example.com"));
        Assert.Empty(Resets(host, "waiting@example.com"));
        Assert.Empty(host.Mail.For("missing@example.com"));
    }

    [Fact]
    public async Task Recovery_WithDeliveryDown_StillAnswersAndLogsNoAddress()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, captureEmail: false);

        using var response = await RecoverAsync(host, "offline@example.com");

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.DoesNotContain(host.Logs, entry => entry.Contains("offline@example.com", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("a@x.com\r\nBcc: b@y.com")]
    [InlineData("without-at-sign")]
    [InlineData(null)]
    public async Task Recovery_InvalidAddress_IsRefused(string? email)
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);

        using var response = await RecoverAsync(host, email);

        Assert.Equal(["email_invalido"], await RegistrationHost.CodesAsync(response));
    }

    [Fact]
    public async Task Recovery_LinkUsesTheConfiguredOriginAndOnlyTheHashIsStored()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("origin@example.com");
        using var request = new HttpRequestMessage(HttpMethod.Post, RecoveryPath)
        {
            Content = JsonContent.Create(new { email = "origin@example.com" })
        };
        request.Headers.Add("X-Forwarded-Host", "evil.example");

        using var response = await host.Client.SendAsync(request, TestContext.Current.CancellationToken);
        using var forgedHost = new HttpRequestMessage(HttpMethod.Post, RecoveryPath)
        {
            Content = JsonContent.Create(new { email = "origin@example.com" })
        };
        forgedHost.Headers.Host = "evil.example";
        using var refused = await host.Client.SendAsync(forgedHost, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        await RegistrationHost.UntilAsync(() => Resets(host, "origin@example.com").Count == 1);
        var body = Resets(host, "origin@example.com")[0].Body;
        var token = RegistrationHost.TokenIn(body);

        Assert.Contains($"{ApiFactory.PublicOrigin}/redefinir-senha#token={token}", body, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", body, StringComparison.Ordinal);
        await using var context = database.CreateAdministrativeContext();
        var account = await AccountAsync("origin@example.com");
        var stored = await context.PasswordResetTokens.SingleAsync(
            t => t.AccountId == account.Id, TestContext.Current.CancellationToken);
        Assert.Equal(
            System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(token)),
            stored.TokenHash);
        Assert.Equal(stored.CreatedAt.AddMinutes(30), stored.ExpiresAt);
    }

    [Fact]
    public async Task Reset_ChangesTheSecretEndsEverySessionUnlocksAndWarns()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("change@example.com");
        using var first = host.CreateBrowser();
        using var second = host.CreateBrowser();
        await first.TrySignInAsync("change@example.com");
        await second.TrySignInAsync("change@example.com");
        var before = await AccountAsync("change@example.com");
        await UpdateAsync("change@example.com", s => s
            .SetProperty(a => a.AccessFailedCount, 5)
            .SetProperty(a => a.LockoutEnd, host.Clock.GetUtcNow().AddMinutes(15)));
        var token = await TokenAsync(host, "change@example.com");
        Assert.Equal(HttpStatusCode.OK, await first.SessionStatusAsync());
        Assert.Equal(HttpStatusCode.OK, await second.SessionStatusAsync());

        using var response = await ResetAsync(host, token);
        await RegistrationHost.UntilAsync(() => Notices(host, "change@example.com").Count == 1);
        var after = await AccountAsync("change@example.com");
        var notice = Notices(host, "change@example.com")[0].Body;

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.False(response.Headers.Contains("Set-Cookie"));
        Assert.NotEqual(before.PasswordHash, after.PasswordHash);
        Assert.NotEqual(before.SecurityStamp, after.SecurityStamp);
        Assert.Equal(0, after.AccessFailedCount);
        Assert.Null(after.LockoutEnd);
        Assert.DoesNotContain("token", notice, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http", notice, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(HttpStatusCode.Unauthorized, await first.SessionStatusAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, await second.SessionStatusAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, await first.TrySignInAsync("change@example.com"));
        Assert.Equal(HttpStatusCode.NoContent, await second.TrySignInAsync("change@example.com", NewSecret));
        await using var context = database.CreateAdministrativeContext();
        Assert.False(await context.PasswordResetTokens.AnyAsync(
            t => t.AccountId == after.Id, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Reset_UnknownExpiredUsedReplacedOrInactive_FailsAlikeWithoutHashing()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);

        foreach (var email in new[] { "expired@example.com", "used@example.com", "replaced@example.com", "gone@example.com" })
        {
            await host.CreateAccountAsync(email);
        }

        var expired = await TokenAsync(host, "expired@example.com");
        host.Clock.Advance(TimeSpan.FromMinutes(30) + TimeSpan.FromSeconds(1));
        var used = await TokenAsync(host, "used@example.com");
        using var consumed = await ResetAsync(host, used);
        Assert.Equal(HttpStatusCode.NoContent, consumed.StatusCode);
        var replaced = await TokenAsync(host, "replaced@example.com");
        var current = await TokenAsync(host, "replaced@example.com");
        var inactive = await TokenAsync(host, "gone@example.com");
        await UpdateAsync("gone@example.com", s => s.SetProperty(a => a.Status, AccountStatus.Pending));
        var hashes = host.Hasher.Hashes;
        var fingerprints = new List<string>();

        foreach (var token in new[]
        {
            expired, used, replaced, inactive, new string('A', 43), current[..42], current + "A",
            current[..42] + "+", null
        })
        {
            using var response = await ResetAsync(host, token);
            fingerprints.Add(await RegistrationHost.FingerprintAsync(response));
        }

        Assert.Contains("link_invalido_ou_vencido", Assert.Single(fingerprints.Distinct()), StringComparison.Ordinal);
        Assert.Equal(hashes, host.Hasher.Hashes);
        using var accepted = await ResetAsync(host, current);
        Assert.Equal(HttpStatusCode.NoContent, accepted.StatusCode);
    }

    [Fact]
    public async Task Reset_WithARefusedSecret_KeepsTheToken()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("weak@example.com");
        var token = await TokenAsync(host, "weak@example.com");
        var hashes = host.Hasher.Hashes;

        using var refused = await ResetAsync(host, token, "curta");
        using var oversized = await ResetAsync(host, token, new string('a', 513));

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.All(await RegistrationHost.CodesAsync(refused), code => Assert.StartsWith("senha_", code));
        Assert.Equal(HttpStatusCode.BadRequest, oversized.StatusCode);
        Assert.Equal(hashes, host.Hasher.Hashes);
        using var accepted = await ResetAsync(host, token);
        Assert.Equal(HttpStatusCode.NoContent, accepted.StatusCode);
    }

    [Fact]
    public async Task Reset_TenParallelUses_ChangeTheSecretOnce()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, new()
        {
            ["Hashing:QueueLimit"] = "20",
            ["Hashing:MaximumWaitMilliseconds"] = "10000"
        });
        await host.CreateAccountAsync("race@example.com");
        var token = await TokenAsync(host, "race@example.com");

        var responses = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => ResetAsync(host, token)));
        await RegistrationHost.UntilAsync(() => Notices(host, "race@example.com").Count > 0);
        await SettleAsync(host);

        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.NoContent);
        Assert.Equal(9, responses.Count(response => response.StatusCode == HttpStatusCode.BadRequest));
        Assert.Single(Notices(host, "race@example.com"));
        Array.ForEach(responses, response => response.Dispose());
    }

    [Fact]
    public async Task Reset_WithTheHashingGateFull_ReturnsUnavailableAndKeepsTheToken()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, new()
        {
            ["Hashing:MaximumConcurrency"] = "1",
            ["Hashing:QueueLimit"] = "0"
        });
        await host.CreateAccountAsync("occupied@example.com");
        var token = await TokenAsync(host, "occupied@example.com");
        var gate = host.Services.GetRequiredService<IPasswordHashingGate>();

        using (await gate.TryEnterAsync(TestContext.Current.CancellationToken))
        {
            using var busy = await ResetAsync(host, token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
            Assert.Equal(["servico_ocupado"], await RegistrationHost.CodesAsync(busy));
        }

        using var accepted = await ResetAsync(host, token);
        Assert.Equal(HttpStatusCode.NoContent, accepted.StatusCode);
    }

    [Fact]
    public async Task Cleanup_RemovesExpiredSessionsAndTokens()
    {
        await using var host = new RegistrationHost(
            database.ApplicationConnectionString, new() { ["Registration:CleanupIntervalMilliseconds"] = "50" });
        await host.CreateAccountAsync("stale@example.com");
        using var browser = host.CreateBrowser();
        await browser.TrySignInAsync("stale@example.com");
        await TokenAsync(host, "stale@example.com");
        var account = await AccountAsync("stale@example.com");

        host.Clock.Advance(TimeSpan.FromHours(2));
        await using var context = database.CreateAdministrativeContext();

        await RegistrationHost.UntilAsync(() =>
            !context.Sessions.Any(s => s.AccountId == account.Id)
            && !context.PasswordResetTokens.Any(t => t.AccountId == account.Id));
    }

    [Fact]
    public async Task Logs_OfTheWholeFlow_CarryNoPersonalDataOrSecrets()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        await host.CreateAccountAsync("quiet@example.com");
        using var browser = host.CreateBrowser();
        var secrets = new List<string> { "quiet@example.com", RegistrationHost.Secret, NewSecret, "Errada-Mas-Longa-Frase" };

        for (var attempt = 0; attempt < LockoutPolicy.MaximumFailures; attempt++)
        {
            await browser.TrySignInAsync("quiet@example.com", "Errada-Mas-Longa-Frase");
        }

        host.Clock.Advance(LockoutPolicy.Duration + TimeSpan.FromSeconds(1));
        var antiforgery = await browser.AntiforgeryAsync();
        secrets.Add(antiforgery);
        await browser.TrySignInAsync("quiet@example.com");
        secrets.AddRange(browser.Cookies.Values);
        await browser.SessionStatusAsync();
        await browser.SendAsync(HttpMethod.Delete, Browser.SessionPath, antiforgery: antiforgery);
        await browser.SignOutAsync();
        var token = await TokenAsync(host, "quiet@example.com");
        secrets.Add(token);
        using var reset = await ResetAsync(host, token);
        await RegistrationHost.UntilAsync(() => Notices(host, "quiet@example.com").Count == 1);
        var account = await AccountAsync("quiet@example.com");
        secrets.Add(account.Id.ToString());
        secrets.Add(account.PasswordHash!);

        Assert.NotEmpty(host.Logs);
        Assert.All(secrets, secret => Assert.DoesNotContain(
            host.Logs, entry => entry.Contains(secret, StringComparison.OrdinalIgnoreCase)));
    }

    private static Task<HttpResponseMessage> RecoverAsync(RegistrationHost host, string? email) =>
        host.Client.PostAsJsonAsync(RecoveryPath, new { email }, TestContext.Current.CancellationToken);

    private static Task<HttpResponseMessage> ResetAsync(RegistrationHost host, string? token, string secret = NewSecret) =>
        host.Client.PostAsJsonAsync(ResetPath, new { token, senha = secret }, TestContext.Current.CancellationToken);

    private static IReadOnlyList<EmailMessage> Resets(RegistrationHost host, string email) =>
        [.. host.Mail.For(email).Where(message => message.Subject == ResetSubject)];

    private static IReadOnlyList<EmailMessage> Notices(RegistrationHost host, string email) =>
        [.. host.Mail.For(email).Where(message => message.Subject == NoticeSubject)];

    private static async Task<string> TokenAsync(RegistrationHost host, string email)
    {
        var before = Resets(host, email).Count;
        using var response = await RecoverAsync(host, email);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        await RegistrationHost.UntilAsync(() => Resets(host, email).Count > before);

        return RegistrationHost.TokenIn(Resets(host, email)[^1].Body);
    }

    private static async Task SettleAsync(RegistrationHost host)
    {
        var marker = $"marker-{Guid.NewGuid():N}@example.com";
        Assert.True(host.Services.GetRequiredService<IRecoveryInbox>()
            .TryEnqueue(new RecoveryMail(RecoveryMailKind.PasswordChanged, marker)));
        await RegistrationHost.UntilAsync(() => host.Mail.For(marker).Count > 0);
    }

    private async Task<Account> AccountAsync(string email)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.Users.AsNoTracking()
            .SingleAsync(account => account.Email == email, TestContext.Current.CancellationToken);
    }

    private async Task UpdateAsync(
        string email,
        Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<Account>> setters)
    {
        await using var context = database.CreateAdministrativeContext();
        await context.Users.Where(account => account.Email == email)
            .ExecuteUpdateAsync(setters, TestContext.Current.CancellationToken);
    }
}
