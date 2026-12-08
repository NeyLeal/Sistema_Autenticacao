using Identity.Application.Email;
using Identity.Application.Limits;
using Identity.Application.Registrations;
using Identity.Domain.Accounts;
using Identity.Domain.Registrations;
using Identity.Domain.Security;
using Identity.Infrastructure.Email;
using Identity.Infrastructure.Passwords;
using Identity.Infrastructure.Registrations;
using MailKit.Security;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Identity.UnitTests;

public sealed class RegistrationRulesTests
{
    [Fact]
    public void Token_IsUrlSafeUniqueAndHashed()
    {
        var first = OpaqueToken.Generate();
        var second = OpaqueToken.Generate();

        Assert.Matches("^[A-Za-z0-9_-]{43}$", first);
        Assert.NotEqual(first, second);
        Assert.True(OpaqueToken.TryHash(first, out var hash));
        Assert.Equal(32, hash.Length);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")]
    public void Token_OfOtherShape_IsRefused(string? token) => Assert.False(OpaqueToken.TryHash(token, out _));

    [Theory]
    [InlineData("person@example.com", true)]
    [InlineData("josé+tag@exemplo.com.br", true)]
    [InlineData("a@x.com\r\nBcc: b@y.com", false)]
    [InlineData("a@x.com, b@y.com", false)]
    [InlineData("\"a\" <b@y.com>", false)]
    [InlineData("a@b@c.com", false)]
    [InlineData("a@.com", false)]
    [InlineData("@example.com", false)]
    [InlineData("a b@example.com", false)]
    public void DeliverableAddress_AcceptsOnlyOneMailbox(string input, bool accepted) =>
        Assert.Equal(accepted, EmailAddress.TryNormalizeDeliverable(input, out _));

    [Fact]
    public void Messages_CarryTheConfiguredOriginAndTheTokenOnlyInTheFragment()
    {
        var messages = new AccountMessages(new Uri("https://portal.example:8443/"));

        var confirmation = messages.Confirmation("a@example.com", "the-token");
        var notice = AccountMessages.ExistingAccount("a@example.com");

        Assert.Contains("https://portal.example:8443/confirmar-email#token=the-token", confirmation.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("?", confirmation.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("http", notice.Body, StringComparison.Ordinal);
    }

    [Fact]
    public void Compose_BuildsPlainTextForASingleRecipient()
    {
        using var mail = SmtpEmailSender.Compose("no-reply@example.com", new EmailMessage("a@example.com", "Assunto", "Texto"));

        Assert.Equal("a@example.com", Assert.Single(mail.To.Mailboxes).Address);
        Assert.Empty(mail.Cc);
        Assert.Empty(mail.Bcc);
        Assert.Equal("Texto", mail.TextBody);
        Assert.Null(mail.HtmlBody);
    }

    [Fact]
    public void WindowCounter_LimitsExpiresAndStaysBounded()
    {
        var clock = new ManualClock();
        var counter = new BoundedWindowCounter(2, TimeSpan.FromMinutes(1), 3, clock);

        Assert.True(counter.TryAcquire("a"));
        Assert.True(counter.TryAcquire("a"));
        Assert.False(counter.TryAcquire("a"));
        for (var key = 0; key < 1000; key++)
        {
            counter.TryAcquire($"key{key}");
        }

        Assert.Equal(3, counter.Count);
        clock.Now += TimeSpan.FromMinutes(1);
        Assert.True(counter.TryAcquire("a"));
        Assert.Equal(1, counter.Count);
    }

    [Fact]
    public async Task HashingGate_NeverExceedsTheConcurrencyAndRefusesWhenTheQueueIsFull()
    {
        var cancellation = TestContext.Current.CancellationToken;
        using var gate = new PasswordHashingGate(Options.Create(new PasswordHashingOptions
        {
            MaximumConcurrency = 2,
            QueueLimit = 1,
            MaximumWaitMilliseconds = 10_000
        }));
        var first = await gate.TryEnterAsync(cancellation);
        var second = await gate.TryEnterAsync(cancellation);
        var queued = gate.TryEnterAsync(cancellation);

        Assert.NotNull(first);
        Assert.NotNull(second);
        Assert.False(queued.IsCompleted);
        Assert.Null(await gate.TryEnterAsync(cancellation));

        first.Dispose();
        first.Dispose();
        using var third = await queued;
        Assert.NotNull(third);
        second.Dispose();
    }

    [Fact]
    public async Task HashingGate_StopsWaitingAfterTheLimit()
    {
        var cancellation = TestContext.Current.CancellationToken;
        using var gate = new PasswordHashingGate(Options.Create(new PasswordHashingOptions
        {
            MaximumConcurrency = 1,
            MaximumWaitMilliseconds = 20
        }));
        using var held = await gate.TryEnterAsync(cancellation);

        Assert.Null(await gate.TryEnterAsync(cancellation));
    }

    [Theory]
    [InlineData("https://portal.example", "Production", true)]
    [InlineData("https://portal.example/", "Production", true)]
    [InlineData("http://localhost:3000", "Development", true)]
    [InlineData("http://portal.example", "Production", false)]
    [InlineData("https://portal.example/app", "Production", false)]
    [InlineData("https://portal.example?x=1", "Production", false)]
    [InlineData("https://portal.example#x", "Production", false)]
    [InlineData("https://user@portal.example", "Production", false)]
    [InlineData("portal.example", "Production", false)]
    [InlineData("ftp://portal.example", "Development", false)]
    [InlineData(null, "Production", false)]
    public void PublicOrigin_IsValidated(string? origin, string environment, bool accepted)
    {
        var validator = new RegistrationOptionsValidator(new FixedEnvironment(environment));

        var result = validator.Validate(null, new RegistrationOptions { PublicOrigin = origin });

        Assert.Equal(accepted, result.Succeeded);
    }

    [Theory]
    [InlineData(SecureSocketOptions.StartTls, "Production", true)]
    [InlineData(SecureSocketOptions.SslOnConnect, "Production", true)]
    [InlineData(SecureSocketOptions.None, "Development", true)]
    [InlineData(SecureSocketOptions.None, "Production", false)]
    [InlineData(SecureSocketOptions.Auto, "Production", false)]
    [InlineData(SecureSocketOptions.StartTlsWhenAvailable, "Production", false)]
    public void SmtpSecurity_RequiresEncryptionOutsideDevelopment(
        SecureSocketOptions security,
        string environment,
        bool accepted)
    {
        var validator = new SmtpOptionsValidator(new FixedEnvironment(environment));

        var result = validator.Validate(null, new SmtpOptions { Security = security, Sender = "no-reply@example.com" });

        Assert.Equal(accepted, result.Succeeded);
    }

    private sealed class ManualClock : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UnixEpoch;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class FixedEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;

        public string ApplicationName { get; set; } = "tests";

        public string ContentRootPath { get; set; } = string.Empty;

        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
