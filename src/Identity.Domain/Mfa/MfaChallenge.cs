using System.Security.Cryptography;

namespace Identity.Domain.Mfa;

public enum MfaChallengePurpose
{
    SecondFactor = 0,
    Enrollment = 1,
    Recovery = 2,
    PasskeyRegistration = 3,
    PasskeyAssertion = 4,
    StepUp = 5
}

public enum MfaOperation
{
    None = 0,
    AddTotp = 1,
    RemoveTotp = 2,
    AddPasskey = 3,
    RemovePasskey = 4,
    RegenerateRecoveryCodes = 5
}

public sealed class MfaChallenge
{
    public static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(10);

    public static readonly TimeSpan CeremonyLifetime = TimeSpan.FromMinutes(5);

    public static readonly TimeSpan StepUpLifetime = TimeSpan.FromMinutes(5);

    private MfaChallenge()
    {
        TokenHash = [];
        SecurityStamp = string.Empty;
    }

    private MfaChallenge(
        byte[] tokenHash,
        Guid accountId,
        MfaChallengePurpose purpose,
        MfaOperation operation,
        string securityStamp,
        DateTimeOffset createdAt,
        TimeSpan lifetime)
    {
        TokenHash = tokenHash;
        AccountId = accountId;
        Purpose = purpose;
        Operation = operation;
        SecurityStamp = securityStamp;
        CreatedAt = createdAt;
        ExpiresAt = createdAt + lifetime;
    }

    public byte[] TokenHash { get; private set; }

    public Guid AccountId { get; private set; }

    public MfaChallengePurpose Purpose { get; private set; }

    public MfaOperation Operation { get; private set; }

    public string SecurityStamp { get; private set; }

    public byte[]? Binding { get; private set; }

    public string? State { get; private set; }

    public Guid? CorrelationId { get; private set; }

    public Guid? RecoveryId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public bool IsPending =>
        Purpose is MfaChallengePurpose.SecondFactor or MfaChallengePurpose.Enrollment or MfaChallengePurpose.Recovery;

    public bool IsValidFor(string securityStamp, DateTimeOffset now) =>
        now < ExpiresAt && string.Equals(SecurityStamp, securityStamp, StringComparison.Ordinal);

    public void LinkRecovery(Guid recoveryId) => RecoveryId = recoveryId;

    public bool IsCeremonyOf(Guid accountId, MfaChallengePurpose purpose, byte[] binding, MfaOperation operation) =>
        AccountId == accountId
        && Purpose == purpose
        && Operation == operation
        && Binding is not null
        && Binding.AsSpan().SequenceEqual(binding);

    public static MfaChallenge Pending(
        byte[] tokenHash,
        Guid accountId,
        MfaChallengePurpose purpose,
        string securityStamp,
        DateTimeOffset now) =>
        new(tokenHash, accountId, purpose, MfaOperation.None, securityStamp, now, PendingLifetime);

    public static MfaChallenge Ceremony(
        byte[] tokenHash,
        Guid accountId,
        MfaChallengePurpose purpose,
        byte[] binding,
        string state,
        string securityStamp,
        DateTimeOffset now,
        MfaOperation operation = MfaOperation.None,
        Guid? correlationId = null,
        Guid? recoveryId = null) =>
        new(tokenHash, accountId, purpose, operation, securityStamp, now, CeremonyLifetime)
        {
            Binding = binding,
            State = state,
            CorrelationId = correlationId,
            RecoveryId = recoveryId
        };

    public static MfaChallenge StepUp(
        Guid accountId,
        MfaOperation operation,
        byte[] binding,
        string securityStamp,
        DateTimeOffset now) =>
        new(NewKey(), accountId, MfaChallengePurpose.StepUp, operation, securityStamp, now, StepUpLifetime)
        {
            Binding = binding
        };

    private static byte[] NewKey() => RandomNumberGenerator.GetBytes(SHA256.HashSizeInBytes);
}
