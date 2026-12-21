using Identity.Domain.Mfa;

namespace Identity.Domain.Sessions;

public sealed class AccountSession
{
    public static readonly TimeSpan IdleLifetime = TimeSpan.FromHours(1);

    public static readonly TimeSpan AbsoluteLifetime = TimeSpan.FromHours(24);

    private AccountSession()
    {
        TokenHash = [];
    }

    private AccountSession(
        byte[] tokenHash,
        Guid accountId,
        DateTimeOffset createdAt,
        AuthenticationMethods methods)
    {
        Methods = methods;
        TokenHash = tokenHash;
        AccountId = accountId;
        CreatedAt = createdAt;
        LastUsedAt = createdAt;
        ExpiresAt = createdAt + AbsoluteLifetime;
    }

    public byte[] TokenHash { get; private set; }

    public Guid AccountId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset LastUsedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public AuthenticationMethods Methods { get; private set; }

    public static AccountSession Open(
        byte[] tokenHash,
        Guid accountId,
        DateTimeOffset createdAt,
        AuthenticationMethods methods = AuthenticationMethods.PasswordProof) =>
        new(tokenHash, accountId, createdAt, methods);
}
