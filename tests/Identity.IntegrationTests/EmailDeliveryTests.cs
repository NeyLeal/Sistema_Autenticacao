using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Identity.Api.Commands;

namespace Identity.IntegrationTests;

public sealed class EmailDeliveryTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private static readonly Uri MailpitAddress = new("http://127.0.0.1:8025");

    [Fact]
    public async Task Register_WithRefusedRecipient_LogsOnlyTheFailureAndResendsLater()
    {
        await using var server = new FakeSmtpServer { RejectsRecipients = true };
        await using var host = Host(server.Port);

        using var refused = await host.RegisterAsync("bounced.person@example.com");
        await RegistrationHost.UntilAsync(() =>
            host.Logs.Any(entry => entry.Contains("Falha no envio de e-mail", StringComparison.Ordinal)));

        Assert.Equal(HttpStatusCode.Accepted, refused.StatusCode);
        Assert.Contains(host.Logs, entry => entry.Contains("SmtpCommandException (SMTP 550)", StringComparison.Ordinal));
        Assert.All(host.Logs, entry =>
        {
            Assert.DoesNotContain("bounced.person", entry, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("confirmar-email", entry, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("rejected RCPT", entry, StringComparison.OrdinalIgnoreCase);
        });

        server.RejectsRecipients = false;
        using var repeated = await host.RegisterAsync("bounced.person@example.com");
        await RegistrationHost.UntilAsync(() => server.Messages.Count == 1);

        var token = RegistrationHost.TokenIn(server.Messages[0].TextBody!);
        using var confirmation = await host.ConfirmAsync(token);
        Assert.Equal(HttpStatusCode.NoContent, confirmation.StatusCode);
        Assert.All(host.Logs, entry => Assert.DoesNotContain(token, entry, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Register_WithUnreachableServer_AnswersTheSameAndKeepsServing()
    {
        await using var host = Host(port: 1);

        using var first = await host.RegisterAsync("offline@example.com");
        await RegistrationHost.UntilAsync(() =>
            host.Logs.Any(entry => entry.Contains("Falha no envio de e-mail", StringComparison.Ordinal)));
        using var second = await host.RegisterAsync("offline@example.com");
        using var live = await host.Client.GetAsync("/health/live", TestContext.Current.CancellationToken);

        Assert.Equal(
            await RegistrationHost.FingerprintAsync(first),
            await RegistrationHost.FingerprintAsync(second));
        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
    }

    [Fact]
    public async Task Invite_WithRefusedRecipient_PrintsOnlyTheCode()
    {
        await using var server = new FakeSmtpServer { RejectsRecipients = true };
        await using var host = Host(server.Port);
        using var output = new StringWriter();

        var code = await InvitationCommand.InviteAsync(
            host.Services,
            "unreachable.admin@example.com",
            output,
            TestContext.Current.CancellationToken);

        Assert.Equal(InvitationCommand.Failure, code);
        Assert.Equal("falha_no_envio", output.ToString().Trim());
        Assert.All(host.Logs, entry =>
            Assert.DoesNotContain("unreachable.admin", entry, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Register_DeliversOnePlainMessageToTheTestMailbox()
    {
        var cancellation = TestContext.Current.CancellationToken;
        var email = $"mailbox-{Guid.NewGuid():N}@example.com";
        await using var host = Host(port: 1025);
        using var mailpit = new HttpClient { BaseAddress = MailpitAddress };

        using var response = await host.RegisterAsync(email);

        var search = new Uri($"/api/v1/search?query=to:{email}", UriKind.Relative);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var found = await mailpit.GetFromJsonAsync<JsonElement>(search, cancellation);
        while (found.GetProperty("messages").GetArrayLength() == 0)
        {
            await Task.Delay(100, limit.Token);
            found = await mailpit.GetFromJsonAsync<JsonElement>(search, cancellation);
        }

        var summary = Assert.Single(found.GetProperty("messages").EnumerateArray());
        var message = await mailpit.GetFromJsonAsync<JsonElement>(
            new Uri($"/api/v1/message/{summary.GetProperty("ID").GetString()}", UriKind.Relative),
            cancellation);
        Assert.Equal(email, Assert.Single(message.GetProperty("To").EnumerateArray()).GetProperty("Address").GetString());
        Assert.Equal("Confirme seu e-mail", message.GetProperty("Subject").GetString());
        Assert.Equal(43, RegistrationHost.TokenIn(message.GetProperty("Text").GetString()!).Length);
        Assert.Equal(string.Empty, message.GetProperty("HTML").GetString());
    }

    private RegistrationHost Host(int port) => new(
        database.ApplicationConnectionString,
        new()
        {
            ["Smtp:Port"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture),
            ["Smtp:Security"] = "None"
        },
        captureEmail: false,
        environment: "Development");
}
