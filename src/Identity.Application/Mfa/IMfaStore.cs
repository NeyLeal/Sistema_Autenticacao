using Identity.Domain.Mfa;
using Identity.Domain.Sessions;

namespace Identity.Application.Mfa;

public sealed record MfaAccount(
    Guid AccountId,
    Guid PersonId,
    string Email,
    string SecurityStamp,
    string? PasswordHash,
    bool Active,
    bool IsAdministrator,
    bool HasTotp,
    int Passkeys,
    bool RecoveryPending)
{
    public bool HasFactor => HasTotp || Passkeys > 0;

    public bool RequiresSecondFactor => SecondFactorPolicy.IsRequired(IsAdministrator, HasFactor, RecoveryPending);

    public override string ToString() => nameof(MfaAccount);
}

public sealed record PasskeyData(
    byte[] CredentialId,
    byte[] PublicKey,
    DateTimeOffset CreatedAt,
    uint SignCount,
    string[] Transports,
    bool IsUserVerified,
    bool IsBackupEligible,
    bool IsBackedUp,
    byte[] AttestationObject,
    byte[] ClientDataJson,
    string? Name)
{
    public override string ToString() => nameof(PasskeyData);
}

public interface IMfaStore
{
    Task<T> InAccountTransactionAsync<T>(
        Guid accountId,
        Func<Task<(bool Commit, T Result)>> work,
        CancellationToken cancellationToken);

    Task<MfaAccount?> FindAccountAsync(Guid accountId, CancellationToken cancellationToken);

    Task<MfaAccount?> FindAccountByEmailAsync(string email, CancellationToken cancellationToken);

    Task<bool> TryHoldSessionAsync(
        Guid accountId,
        byte[] sessionHash,
        bool requiresSecondFactor,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task<MfaChallenge?> FindChallengeAsync(byte[] tokenHash, CancellationToken cancellationToken);

    Task<MfaChallenge?> FindBoundChallengeAsync(
        Guid accountId,
        MfaChallengePurpose purpose,
        byte[] binding,
        MfaOperation operation,
        CancellationToken cancellationToken);

    Task SaveChallengeAsync(MfaChallenge challenge, CancellationToken cancellationToken);

    Task<bool> TryConsumeChallengeAsync(byte[] tokenHash, CancellationToken cancellationToken);

    Task DeleteChallengesAsync(Guid accountId, CancellationToken cancellationToken);

    Task EndBoundEnrollmentsAsync(byte[] binding, CancellationToken cancellationToken);

    Task ReleaseAttemptAsync(Guid accountId, CancellationToken cancellationToken);

    Task ResetAttemptsAsync(Guid accountId, CancellationToken cancellationToken);

    Task RotateSecurityStampAsync(Guid accountId, CancellationToken cancellationToken);

    Task<TotpFactor?> FindTotpAsync(Guid accountId, CancellationToken cancellationToken);

    Task ReplaceTotpAsync(TotpFactor factor, CancellationToken cancellationToken);

    Task<bool> TryAcceptTotpStepAsync(
        Guid accountId,
        long timeStep,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task DeleteTotpAsync(Guid accountId, CancellationToken cancellationToken);

    Task<bool> TryConsumeRecoveryCodeAsync(Guid accountId, byte[] codeHash, CancellationToken cancellationToken);

    Task ReplaceRecoveryCodesAsync(
        Guid accountId,
        IReadOnlyCollection<byte[]> codeHashes,
        CancellationToken cancellationToken);

    Task<int> CountRecoveryCodesAsync(Guid accountId, CancellationToken cancellationToken);

    Task<IReadOnlyList<PasskeyData>> ListPasskeysAsync(Guid accountId, CancellationToken cancellationToken);

    Task<bool> CredentialExistsAsync(byte[] credentialId, CancellationToken cancellationToken);

    Task AddPasskeyAsync(Guid accountId, PasskeyData passkey, CancellationToken cancellationToken);

    Task<bool> TryUpdatePasskeyAsync(Guid accountId, PasskeyData passkey, CancellationToken cancellationToken);

    Task<bool> TryDeletePasskeyAsync(Guid accountId, byte[] credentialId, CancellationToken cancellationToken);

    Task SaveRecoveryAsync(MfaRecovery recovery, CancellationToken cancellationToken);

    Task<bool> TryConsumeRecoveryAsync(
        Guid accountId,
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task<Guid?> FindRecoveryCorrelationAsync(Guid accountId, CancellationToken cancellationToken);

    Task<Guid?> FindRedeemableRecoveryCorrelationAsync(
        Guid accountId,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task DeleteRecoveryAsync(Guid accountId, CancellationToken cancellationToken);

    Task OpenSessionAsync(AccountSession session, byte[]? replacedTokenHash, CancellationToken cancellationToken);

    Task DeleteSessionsAsync(Guid accountId, CancellationToken cancellationToken);

    Task RevokeGrantsAsync(Guid personId, CancellationToken cancellationToken);

    Task RecordAsync(IReadOnlyCollection<MfaAuditEvent> auditEvents, CancellationToken cancellationToken);

    Task DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken);
}
