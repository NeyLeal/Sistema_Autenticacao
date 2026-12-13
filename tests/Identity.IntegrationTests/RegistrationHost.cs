using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Identity.Application.Email;
using Identity.Application.Registrations;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Passwords;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

internal sealed class RegistrationHost : IAsyncDisposable
{
    public const string RegistrationPath = "/api/v1/contas/registro";
    public const string ConfirmationPath = "/api/v1/contas/confirmacao";
    public const string RemoteAddressHeader = "X-Test-Remote-Address";
    public const string Secret = "Cavalo-Bateria-Grampo";

    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    private readonly ApiFactory _factory;
    private readonly WebApplicationFactory<Program> _configured;

    public RegistrationHost(
        string connectionString,
        Dictionary<string, string>? settings = null,
        bool captureEmail = true,
        string environment = "Production",
        Action<IServiceCollection>? configureServices = null)
    {
        _factory = new ApiFactory(connectionString, environment);
        _configured = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("RateLimits:RequestsPerMinutePerAddress", "1000");

            foreach (var (key, value) in settings ?? [])
            {
                builder.UseSetting(key, value);
            }

            builder.ConfigureTestServices(services =>
            {
                services.AddSingleton<TimeProvider>(Clock);
                services.AddSingleton<IStartupFilter, RemoteAddressFilter>();
                services.AddScoped<IPasswordHasher<Account>>(_ => Hasher);

                if (captureEmail)
                {
                    services.AddSingleton<IEmailSender>(Mail);
                }

                configureServices?.Invoke(services);
            });
        });

        try
        {
            Client = _configured.CreateClient(new WebApplicationFactoryClientOptions
            {
                BaseAddress = new Uri("https://localhost"),
                AllowAutoRedirect = false
            });
        }
        catch
        {
            _factory.Dispose();
            throw;
        }
    }

    public HttpClient Client { get; }

    public Browser CreateBrowser() => new(_configured.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
        HandleCookies = false
    }));

    public async Task CreateAccountAsync(string email)
    {
        using var response = await ConfirmAsync(await RequestTokenAsync(email));
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    public TestClock Clock { get; } = new();

    public CapturingEmailSender Mail { get; } = new();

    public CountingHasher Hasher { get; } = new();

    public IServiceProvider Services => _configured.Services;

    public IReadOnlyCollection<string> Logs => _factory.Logs.Entries;

    public Task<HttpResponseMessage> RegisterAsync(string? email) =>
        Client.PostAsJsonAsync(RegistrationPath, new { email }, TestContext.Current.CancellationToken);

    public Task<HttpResponseMessage> ConfirmAsync(string? token, string? secret = Secret) =>
        Client.PostAsJsonAsync(ConfirmationPath, new { token, senha = secret }, TestContext.Current.CancellationToken);

    public async Task<string> RequestTokenAsync(string email)
    {
        var before = Mail.For(email).Count;
        using var response = await RegisterAsync(email);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        await UntilAsync(() => Mail.For(email).Count > before);

        return TokenIn(Mail.For(email)[^1].Body);
    }

    public async Task SettleAsync()
    {
        var marker = $"marker-{Guid.NewGuid():N}@example.com";
        Assert.True(Services.GetRequiredService<IRegistrationInbox>().TryEnqueue(marker));
        await UntilAsync(() => Mail.For(marker).Count > 0);
    }

    public static string TokenIn(string body) =>
        Regex.Match(body, "#token=([A-Za-z0-9_-]{43})").Groups[1].Value;

    public static async Task UntilAsync(Func<bool> condition)
    {
        using var limit = new CancellationTokenSource(Patience);

        while (!condition())
        {
            await Task.Delay(20, limit.Token);
        }
    }

    public static async Task<string[]> CodesAsync(HttpResponseMessage response)
    {
        using var problem = JsonDocument.Parse(
            await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));

        return [.. problem.RootElement.GetProperty("codigos").EnumerateArray().Select(code => code.GetString()!)];
    }

    public static async Task<string> FingerprintAsync(HttpResponseMessage response)
    {
        var headers = response.Headers.Concat(response.Content.Headers)
            .Where(header => header.Key != "Date")
            .Select(header => $"{header.Key}: {string.Join(",", header.Value)}")
            .Order(StringComparer.Ordinal);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var stable = Regex.Replace(body, "\"traceId\":\"[^\"]*\"", "\"traceId\":\"\"");

        return $"{(int)response.StatusCode}\n{string.Join('\n', headers.Where(line => !line.StartsWith("Content-Length", StringComparison.Ordinal)))}\n{stable}";
    }

    public async ValueTask DisposeAsync()
    {
        Client.Dispose();
        await _configured.DisposeAsync();
        await _factory.DisposeAsync();
    }

    private sealed class RemoteAddressFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, following) =>
            {
                if (IPAddress.TryParse(context.Request.Headers[RemoteAddressHeader].ToString(), out var address))
                {
                    context.Connection.RemoteIpAddress = address;
                }

                return following(context);
            });
            next(app);
        };
    }
}

internal sealed class TestClock : TimeProvider
{
    private long _offsetTicks;

    public override DateTimeOffset GetUtcNow() =>
        System.GetUtcNow() + TimeSpan.FromTicks(Interlocked.Read(ref _offsetTicks));

    public void Advance(TimeSpan duration) => Interlocked.Add(ref _offsetTicks, duration.Ticks);
}

internal sealed class CapturingEmailSender : IEmailSender
{
    private readonly ConcurrentQueue<EmailMessage> _sent = new();

    public Task Gate { get; set; } = Task.CompletedTask;

    public async Task SendAsync(EmailMessage message, CancellationToken cancellationToken)
    {
        await Gate.WaitAsync(cancellationToken);
        _sent.Enqueue(message);
    }

    public IReadOnlyList<EmailMessage> For(string recipient) =>
        [.. _sent.Where(message => string.Equals(message.Recipient, recipient, StringComparison.OrdinalIgnoreCase))];
}

internal sealed class CountingHasher : IPasswordHasher<Account>
{
    private readonly Argon2idPasswordHasher _inner = new();
    private int _hashes;
    private int _verifications;

    public int Hashes => Volatile.Read(ref _hashes);

    public int Verifications => Volatile.Read(ref _verifications);

    public string HashPassword(Account user, string password)
    {
        Interlocked.Increment(ref _hashes);
        return _inner.HashPassword(user, password);
    }

    public PasswordVerificationResult VerifyHashedPassword(Account user, string hashedPassword, string providedPassword)
    {
        Interlocked.Increment(ref _verifications);
        return _inner.VerifyHashedPassword(user, hashedPassword, providedPassword);
    }
}
