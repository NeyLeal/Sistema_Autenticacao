using Identity.Application.Sessions;
using Identity.Domain.Mfa;
using Identity.Domain.Security;
using Identity.Domain.Sessions;

namespace Identity.Application.Mfa;

public sealed record Pending(MfaChallenge Challenge, MfaAccount Account)
{
    public override string ToString() => nameof(Pending);
}

public sealed class PendingSignIn(
    IMfaStore store,
    ISignInStore attempts,
    ITotpSecretProtector protector,
    IMfaAuditDiagnostics diagnostics,
    TimeProvider clock)
{
    public async Task<Pending?> FindAsync(string? token, CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(token, out var hash)
            || await store.FindChallengeAsync(hash, cancellationToken) is not { IsPending: true } challenge
            || await store.FindAccountAsync(challenge.AccountId, cancellationToken) is not { Active: true } account
            || !challenge.IsValidFor(account.SecurityStamp, clock.GetUtcNow()))
        {
            return null;
        }

        return new Pending(challenge, account);
    }

    public Task CancelAsync(Pending pending, CancellationToken cancellationToken) =>
        store.InAccountTransactionAsync(
            pending.Account.AccountId,
            async () =>
            {
                await store.EndBoundEnrollmentsAsync(pending.Challenge.TokenHash, cancellationToken);
                await store.TryConsumeChallengeAsync(pending.Challenge.TokenHash, cancellationToken);

                return (true, true);
            },
            cancellationToken);

    public async Task<MfaResult> VerifyTotpAsync(
        Pending pending,
        string? code,
        string? replacedSessionToken,
        CancellationToken cancellationToken)
    {
        if (!protector.IsAvailable)
        {
            return MfaStatus.Unavailable;
        }

        return await CompleteAsync(
            pending,
            AuthenticationMethods.Totp,
            replacedSessionToken,
            async () =>
            {
                var now = clock.GetUtcNow();
                var factor = await store.FindTotpAsync(pending.Account.AccountId, cancellationToken);

                if (factor?.ConfirmedAt is null)
                {
                    return false;
                }

                var secret = protector.Unprotect(
                    factor.AccountId,
                    new ProtectedSecret(factor.Nonce, factor.Ciphertext, factor.Tag));

                return secret is not null
                    && Totp.TryMatch(secret, code, now, factor.LastAcceptedStep, out var step)
                    && await store.TryAcceptTotpStepAsync(factor.AccountId, step, now, cancellationToken);
            },
            cancellationToken);
    }

    public async Task<MfaResult> VerifyRecoveryCodeAsync(
        Pending pending,
        string? code,
        string? replacedSessionToken,
        CancellationToken cancellationToken)
    {
        return await CompleteAsync(
            pending,
            AuthenticationMethods.RecoveryCode,
            replacedSessionToken,
            async () => RecoveryCode.TryHash(code, out var hash)
                && await store.TryConsumeRecoveryCodeAsync(pending.Account.AccountId, hash, cancellationToken),
            cancellationToken);
    }

    public Task<MfaResult> VerifyPasskeyAsync(
        Pending pending,
        PasskeyData? verified,
        string? replacedSessionToken,
        CancellationToken cancellationToken) =>
        CompleteAsync(
            pending,
            AuthenticationMethods.Passkey,
            replacedSessionToken,
            async () => verified is not null
                && await store.TryUpdatePasskeyAsync(pending.Account.AccountId, verified, cancellationToken),
            cancellationToken);

    public async Task<MfaResult> AcceptRecoveryAsync(
        Pending pending,
        string? authorization,
        CancellationToken cancellationToken)
    {
        var accountId = pending.Account.AccountId;
        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var next);

        var audit = new MfaOperationAudit(
            store,
            clock,
            MfaAuditAction.RecoveryAuthorizationUsed,
            null,
            await FindRecoveryLinkAsync(pending.Challenge.TokenHash));
        await audit.StartAsync();

        var result = await audit.GuardAsync(
            () => store.InAccountTransactionAsync(
                accountId,
                async () =>
                {
                    var now = clock.GetUtcNow();
                    var current = await store.FindAccountAsync(accountId, cancellationToken);
                    var challenge = await store.FindChallengeAsync(pending.Challenge.TokenHash, cancellationToken);

                    var emission = await store.FindRecoveryCorrelationAsync(accountId, cancellationToken);

                    if (current is not { Active: true, RecoveryPending: true }
                        || challenge is not { Purpose: MfaChallengePurpose.Recovery, RecoveryId: { } linked }
                        || emission != linked
                        || challenge.AccountId != accountId
                        || !challenge.IsValidFor(current.SecurityStamp, now)
                        || !await attempts.TryReserveAttemptAsync(accountId, now, cancellationToken))
                    {
                        return (false, MfaResult.InvalidCredentials);
                    }

                    if (!OpaqueToken.TryHash(authorization, out var hash)
                        || !await store.TryConsumeRecoveryAsync(accountId, hash, now, cancellationToken))
                    {
                        return (true, MfaResult.InvalidCredentials);
                    }

                    if (audit.RecoveryId != linked
                        || !await store.TryConsumeChallengeAsync(challenge.TokenHash, cancellationToken))
                    {
                        return (false, MfaResult.InvalidCredentials);
                    }

                    await store.ReleaseAttemptAsync(accountId, cancellationToken);
                    var enrollment = MfaChallenge.Pending(
                        next!, accountId, MfaChallengePurpose.Enrollment, current.SecurityStamp, now);
                    enrollment.LinkRecovery(linked);
                    await store.SaveChallengeAsync(enrollment, cancellationToken);
                    await audit.AppliedAsync();

                    return (true, new MfaResult(MfaStatus.Done) { Token = token });
                },
                cancellationToken));

        if (result.Status != MfaStatus.Done)
        {
            await audit.RefusedAsync();
        }

        return result;
    }

    public async Task RefuseRecoveryAsync(string? token)
    {
        var link = OpaqueToken.TryHash(token, out var hash) ? await FindRecoveryLinkAsync(hash) : null;
        await new MfaOperationAudit(store, clock, MfaAuditAction.RecoveryAuthorizationUsed, null, link)
            .RefuseUnstartedAsync();
    }

    private async Task<Guid?> FindRecoveryLinkAsync(byte[] tokenHash)
    {
        using var deadline = new CancellationTokenSource(MfaOperationAudit.WriteDeadline);

        try
        {
            if (await store.FindChallengeAsync(tokenHash, deadline.Token)
                    is not { Purpose: MfaChallengePurpose.Recovery, RecoveryId: { } linked } challenge
                || await store.FindAccountAsync(challenge.AccountId, deadline.Token)
                    is not { Active: true, RecoveryPending: true } account
                || !challenge.IsValidFor(account.SecurityStamp, clock.GetUtcNow())
                || await store.FindRedeemableRecoveryCorrelationAsync(
                    account.AccountId,
                    clock.GetUtcNow(),
                    deadline.Token) != linked)
            {
                return null;
            }

            return linked;
        }
        catch (Exception exception)
        {
            diagnostics.RecoveryLinkUnavailable(exception.GetType().Name);

            return null;
        }
    }

    private async Task<MfaResult> CompleteAsync(
        Pending pending,
        AuthenticationMethods method,
        string? replacedSessionToken,
        Func<Task<bool>> prove,
        CancellationToken cancellationToken)
    {
        var accountId = pending.Account.AccountId;

        if (pending.Challenge.Purpose != MfaChallengePurpose.SecondFactor)
        {
            return MfaResult.InvalidCredentials;
        }

        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var hash);
        OpaqueToken.TryHash(replacedSessionToken, out var replaced);

        return await store.InAccountTransactionAsync(
            accountId,
            async () =>
            {
                var current = await store.FindAccountAsync(accountId, cancellationToken);

                if (current is not { Active: true }
                    || !pending.Challenge.IsValidFor(current.SecurityStamp, clock.GetUtcNow())
                    || !await attempts.TryReserveAttemptAsync(accountId, clock.GetUtcNow(), cancellationToken))
                {
                    return (false, MfaResult.InvalidCredentials);
                }

                if (!await prove())
                {
                    return (true, MfaResult.InvalidCredentials);
                }

                if (!await store.TryConsumeChallengeAsync(pending.Challenge.TokenHash, cancellationToken))
                {
                    return (false, MfaResult.InvalidCredentials);
                }

                await store.ResetAttemptsAsync(accountId, cancellationToken);
                await store.OpenSessionAsync(
                    AccountSession.Open(hash!, accountId, clock.GetUtcNow(), AuthenticationMethods.PasswordProof | method),
                    replaced,
                    cancellationToken);

                return (true, new MfaResult(MfaStatus.Done) { Token = token });
            },
            cancellationToken);
    }
}
