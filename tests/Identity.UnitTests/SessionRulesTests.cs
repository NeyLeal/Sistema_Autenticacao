using Identity.Application.Registrations;
using Identity.Domain.Accounts;
using Identity.Domain.Recovery;
using Identity.Domain.Security;
using Identity.Domain.Sessions;

namespace Identity.UnitTests;

public sealed class SessionRulesTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Session_LastsOneIdleHourAndOneDayAtMost()
    {
        var session = AccountSession.Open(new byte[OpaqueToken.HashLength], Guid.NewGuid(), Start);

        Assert.Equal(TimeSpan.FromHours(1), AccountSession.IdleLifetime);
        Assert.Equal(Start, session.LastUsedAt);
        Assert.Equal(Start.AddHours(24), session.ExpiresAt);
    }

    [Fact]
    public void Lockout_IsFiveFailuresForFifteenMinutes()
    {
        Assert.Equal(5, LockoutPolicy.MaximumFailures);
        Assert.Equal(TimeSpan.FromMinutes(15), LockoutPolicy.Duration);
    }

    [Fact]
    public void ResetToken_ExpiresInThirtyMinutes()
    {
        var reset = PasswordResetToken.Issue(Guid.NewGuid(), new byte[OpaqueToken.HashLength], Start);

        Assert.Equal(Start.AddMinutes(30), reset.ExpiresAt);
    }

    [Fact]
    public void ResetMessage_CarriesTheTokenOnlyInTheFragmentOfThePublicOrigin()
    {
        var token = OpaqueToken.Generate();
        var messages = new AccountMessages(new Uri("https://portal.example"));

        var message = messages.PasswordReset("person@example.com", token);

        Assert.Equal("person@example.com", message.Recipient);
        Assert.Contains($"https://portal.example/redefinir-senha#token={token}", message.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(token, message.Subject, StringComparison.Ordinal);
    }

    [Fact]
    public void ChangedMessage_HasNoLink()
    {
        var message = AccountMessages.PasswordChanged("person@example.com");

        Assert.DoesNotContain("http", message.Body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("#token=", message.Body, StringComparison.Ordinal);
    }
}
