namespace Identity.Domain.Mfa;

public sealed class MfaRecovery
{
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    private MfaRecovery()
    {
        TokenHash = [];
    }

    public MfaRecovery(Guid accountId, byte[] tokenHash, DateTimeOffset issuedAt, Guid correlationId)
    {
        AccountId = accountId;
        TokenHash = tokenHash;
        IssuedAt = issuedAt;
        ExpiresAt = issuedAt + Lifetime;
        CorrelationId = correlationId;
    }

    public Guid AccountId { get; private set; }

    public byte[] TokenHash { get; private set; }

    public DateTimeOffset IssuedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public DateTimeOffset? ConsumedAt { get; private set; }

    public Guid CorrelationId { get; private set; }
}
