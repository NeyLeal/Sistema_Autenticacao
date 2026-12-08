namespace Identity.Domain.Recovery;

public sealed class PasswordResetToken
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    private PasswordResetToken()
    {
        TokenHash = [];
    }

    private PasswordResetToken(Guid accountId, byte[] tokenHash, DateTimeOffset createdAt)
    {
        AccountId = accountId;
        TokenHash = tokenHash;
        CreatedAt = createdAt;
        ExpiresAt = createdAt + Lifetime;
    }

    public Guid AccountId { get; private set; }

    public byte[] TokenHash { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public static PasswordResetToken Issue(Guid accountId, byte[] tokenHash, DateTimeOffset createdAt) =>
        new(accountId, tokenHash, createdAt);
}
