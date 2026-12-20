namespace Identity.Domain.Mfa;

public sealed class TotpFactor
{
    public static readonly TimeSpan EnrollmentLifetime = TimeSpan.FromMinutes(10);

    private TotpFactor()
    {
        Nonce = [];
        Ciphertext = [];
        Tag = [];
        Binding = [];
        OpeningHash = [];
    }

    public TotpFactor(
        Guid accountId,
        byte[] nonce,
        byte[] ciphertext,
        byte[] tag,
        byte[] binding,
        byte[] openingHash,
        DateTimeOffset createdAt,
        Guid correlationId,
        Guid? recoveryId = null)
    {
        AccountId = accountId;
        Nonce = nonce;
        Ciphertext = ciphertext;
        Tag = tag;
        Binding = binding;
        OpeningHash = openingHash;
        CreatedAt = createdAt;
        CorrelationId = correlationId;
        RecoveryId = recoveryId;
    }

    public Guid AccountId { get; private set; }

    public byte[] Nonce { get; private set; }

    public byte[] Ciphertext { get; private set; }

    public byte[] Tag { get; private set; }

    public byte[] Binding { get; private set; }

    public byte[] OpeningHash { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public Guid CorrelationId { get; private set; }

    public Guid? RecoveryId { get; private set; }

    public DateTimeOffset? ConfirmedAt { get; private set; }

    public long? LastAcceptedStep { get; private set; }

    public bool IsEnrollmentOf(byte[] binding) =>
        ConfirmedAt is null && Binding.AsSpan().SequenceEqual(binding);

    public bool IsOpening(byte[] openingHash, byte[] binding) =>
        IsEnrollmentOf(binding) && OpeningHash.AsSpan().SequenceEqual(openingHash);

    public bool CanBeConfirmedBy(byte[] binding, DateTimeOffset now) =>
        IsEnrollmentOf(binding) && now < CreatedAt + EnrollmentLifetime;
}
