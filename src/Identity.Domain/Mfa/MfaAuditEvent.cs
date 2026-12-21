namespace Identity.Domain.Mfa;

public enum MfaAuditAction
{
    RecoveryStarted = 0,
    RecoveryAuthorizationUsed = 1,
    RecoveryCompleted = 2,
    TotpAdded = 3,
    TotpRemoved = 4,
    PasskeyAdded = 5,
    PasskeyRemoved = 6,
    RecoveryCodesRegenerated = 7
}

public enum MfaAuditResult
{
    Applied = 0,
    Refused = 1,
    Started = 2,
    AttemptRefused = 3
}

public sealed class MfaAuditEvent
{
    public static readonly TimeSpan Retention = TimeSpan.FromDays(365);

    public MfaAuditEvent(
        Guid id,
        DateTimeOffset occurredAt,
        MfaAuditAction action,
        MfaAuditResult result,
        Guid correlationId,
        Guid? recoveryId = null)
    {
        Id = id;
        OccurredAt = occurredAt;
        Action = action;
        Result = result;
        CorrelationId = correlationId;
        RecoveryId = recoveryId;
    }

    public Guid Id { get; private set; }

    public DateTimeOffset OccurredAt { get; private set; }

    public MfaAuditAction Action { get; private set; }

    public MfaAuditResult Result { get; private set; }

    public Guid CorrelationId { get; private set; }

    public Guid? RecoveryId { get; private set; }
}
