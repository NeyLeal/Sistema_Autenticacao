using System.Net;
using System.Text;
using Identity.Application.Accounts;
using Identity.Infrastructure.Registrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Identity.IntegrationTests;

public sealed class AccountEndpointLimitTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private static readonly Dictionary<string, string> DefaultAddressLimit =
        new() { ["RateLimits:RequestsPerMinutePerAddress"] = "5" };

    [Fact]
    public async Task AnonymousRoutes_OverTheAddressLimit_ReturnTooManyRequests()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, DefaultAddressLimit);

        for (var attempt = 0; attempt < 5; attempt++)
        {
            using var allowed = await SendAsync(host, "203.0.113.7", $"198.51.100.{attempt}");
            Assert.Equal(HttpStatusCode.Accepted, allowed.StatusCode);
        }

        using var refused = await SendAsync(host, "203.0.113.7", "198.51.100.200");
        using var confirmation = await SendAsync(host, "203.0.113.7", path: RegistrationHost.ConfirmationPath);
        using var mapped = await SendAsync(host, "::ffff:203.0.113.7");
        using var other = await SendAsync(host, "203.0.113.8");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(["muitos_pedidos"], await RegistrationHost.CodesAsync(refused));
        Assert.True(refused.Headers.CacheControl?.NoStore);
        Assert.NotNull(refused.Headers.RetryAfter);
        Assert.Equal(HttpStatusCode.TooManyRequests, confirmation.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, mapped.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, other.StatusCode);

        host.Clock.Advance(TimeSpan.FromMinutes(1));
        using var renewed = await SendAsync(host, "203.0.113.7");
        Assert.Equal(HttpStatusCode.Accepted, renewed.StatusCode);
    }

    [Fact]
    public async Task AnonymousRoutes_Ipv6InTheSameNetwork_ShareTheLimit()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, DefaultAddressLimit);

        for (var attempt = 1; attempt <= 5; attempt++)
        {
            using var allowed = await SendAsync(host, $"2001:db8:1:1::{attempt}");
            Assert.Equal(HttpStatusCode.Accepted, allowed.StatusCode);
        }

        using var refused = await SendAsync(host, "2001:db8:1:1:ffff::1");
        using var otherNetwork = await SendAsync(host, "2001:db8:1:2::1");

        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, otherNetwork.StatusCode);
    }

    [Fact]
    public async Task Confirm_WithTheHashingGateFull_ReturnsUnavailableAndKeepsTheToken()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, new()
        {
            ["Hashing:MaximumConcurrency"] = "1",
            ["Hashing:QueueLimit"] = "0"
        });
        var token = await host.RequestTokenAsync("busy@example.com");
        var gate = host.Services.GetRequiredService<IPasswordHashingGate>();

        using (await gate.TryEnterAsync(TestContext.Current.CancellationToken))
        {
            using var busy = await host.ConfirmAsync(token);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, busy.StatusCode);
            Assert.Equal(["servico_ocupado"], await RegistrationHost.CodesAsync(busy));
            Assert.Equal(0, host.Hasher.Hashes);
        }

        using var accepted = await host.ConfirmAsync(token);
        Assert.Equal(HttpStatusCode.NoContent, accepted.StatusCode);
    }

    [Fact]
    public async Task Register_ManyRecipientsWithStalledDelivery_StaysWithinTheQueue()
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString, new()
        {
            ["RateLimits:RequestsPerMinutePerAddress"] = "2000",
            ["Registration:QueueCapacity"] = "20"
        });
        var release = new TaskCompletionSource();
        host.Mail.Gate = release.Task;

        for (var recipient = 0; recipient < 1000; recipient++)
        {
            using var response = await host.RegisterAsync($"flood{recipient}@example.com");
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        }

        Assert.InRange(host.Services.GetRequiredService<RegistrationInbox>().Count, 0, 20);
        release.SetResult();
    }

    [Theory]
    [InlineData(RegistrationHost.RegistrationPath)]
    [InlineData(RegistrationHost.ConfirmationPath)]
    public async Task AnonymousRoutes_RefuseLargeBodiesAndOtherContentTypes(string path)
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        var huge = $$"""{"email":"{{new string('a', 1_048_576)}}"}""";
        using var declared = new StringContent(huge, Encoding.UTF8, "application/json");
        using var streamed = new StreamContent(new NonSeekableStream(Encoding.UTF8.GetBytes(huge)));
        streamed.Headers.ContentType = new("application/json");
        using var text = new StringContent("""{"email":"a@example.com"}""", Encoding.UTF8, "text/plain");
        using var broken = new StringContent("{", Encoding.UTF8, "application/json");
        using var nested = new StringContent(
            $$"""{"x":{{new string('[', 40)}}{{new string(']', 40)}}}""",
            Encoding.UTF8,
            "application/json");

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, await PostAsync(host, path, declared));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, await PostAsync(host, path, streamed));
        Assert.Equal(HttpStatusCode.UnsupportedMediaType, await PostAsync(host, path, text));
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(host, path, broken));
        Assert.Equal(HttpStatusCode.BadRequest, await PostAsync(host, path, nested));
    }

    [Theory]
    [InlineData(RegistrationHost.RegistrationPath)]
    [InlineData(RegistrationHost.ConfirmationPath)]
    public async Task AnonymousRoutes_GrantNoCrossOriginAccess(string path)
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);
        using var preflight = new HttpRequestMessage(HttpMethod.Options, path);
        preflight.Headers.Add("Origin", "https://evil.example");
        preflight.Headers.Add("Access-Control-Request-Method", "POST");

        using var response = await host.Client.SendAsync(preflight, TestContext.Current.CancellationToken);

        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.Equal("nosniff", string.Join(",", response.Headers.GetValues("X-Content-Type-Options")));
    }

    [Theory]
    [InlineData("a@x.com\r\nBcc: b@y.com")]
    [InlineData("a@x.com, b@y.com")]
    [InlineData("\"a\" <b@y.com>")]
    [InlineData("without-at-sign")]
    [InlineData(null)]
    public async Task Register_InvalidAddress_IsRefusedWithoutDelivery(string? email)
    {
        await using var host = new RegistrationHost(database.ApplicationConnectionString);

        using var response = await host.RegisterAsync(email);
        await host.SettleAsync();

        Assert.Equal(["email_invalido"], await RegistrationHost.CodesAsync(response));
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Empty(host.Mail.For("b@y.com"));
        Assert.Empty(host.Mail.For("a@x.com"));
    }

    [Theory]
    [InlineData("Registration:PublicOrigin", "")]
    [InlineData("Registration:PublicOrigin", "http://portal.example")]
    [InlineData("Registration:PublicOrigin", "https://portal.example/app")]
    [InlineData("Smtp:Security", "None")]
    public void Startup_WithUnsafeEmailSettings_Fails(string key, string value)
    {
        var exception = Assert.Throws<OptionsValidationException>(() =>
            new RegistrationHost(database.ApplicationConnectionString, new() { [key] = value }));

        Assert.Contains(key, exception.Message, StringComparison.Ordinal);

        if (value.Length > 0)
        {
            Assert.DoesNotContain(value, exception.ToString(), StringComparison.Ordinal);
        }
    }

    private static async Task<HttpStatusCode> PostAsync(RegistrationHost host, string path, HttpContent content)
    {
        using var response = await host.Client.PostAsync(path, content, TestContext.Current.CancellationToken);
        Assert.True(response.Headers.CacheControl?.NoStore);

        return response.StatusCode;
    }

    private static async Task<HttpResponseMessage> SendAsync(
        RegistrationHost host,
        string address,
        string? forwardedFor = null,
        string path = RegistrationHost.RegistrationPath)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new StringContent("""{"email":"limit@example.com"}""", Encoding.UTF8, "application/json")
        };
        request.Headers.Add(RegistrationHost.RemoteAddressHeader, address);

        if (forwardedFor is not null)
        {
            request.Headers.Add("X-Forwarded-For", forwardedFor);
        }

        return await host.Client.SendAsync(request, TestContext.Current.CancellationToken);
    }

    private sealed class NonSeekableStream(byte[] content) : MemoryStream(content)
    {
        public override bool CanSeek => false;
    }
}
