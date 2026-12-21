using Identity.Application.Accounts;
using Identity.Application.Sessions;
using Identity.Domain.Mfa;
using Identity.Domain.Passwords;
using Identity.Domain.Security;

namespace Identity.Application.Mfa;

public sealed record MfaOverview(
    bool Required,
    bool Totp,
    IReadOnlyList<PasskeyData> Passkeys,
    int RecoveryCodesLeft)
{
    public override string ToString() => nameof(MfaOverview);
}

public sealed record ReauthenticationProof(
    string? Password,
    string? Code,
    string? RecoveryCode,
    PasskeyData? Passkey,
    string? CeremonyStamp = null)
{
    public override string ToString() => nameof(ReauthenticationProof);
}

public sealed class FactorManagement(
    IMfaStore store,
    ISignInStore attempts,
    IPasswordVerifier passwords,
    IPasswordHashingGate hashing,
    ITotpSecretProtector protector,
    TimeProvider clock)
{
    public async Task<MfaOverview?> DescribeAsync(Guid accountId, CancellationToken cancellationToken)
    {
        var account = await store.FindAccountAsync(accountId, cancellationToken);

        return account is null
            ? null
            : new MfaOverview(
                account.RequiresSecondFactor,
                account.HasTotp,
                await store.ListPasskeysAsync(accountId, cancellationToken),
                await store.CountRecoveryCodesAsync(accountId, cancellationToken));
    }

    public Task<bool> TryReserveAsync(Guid accountId, CancellationToken cancellationToken) =>
        attempts.TryReserveAttemptAsync(accountId, clock.GetUtcNow(), cancellationToken);

    public async Task<string?> SaveCeremonyAsync(
        Guid accountId,
        byte[] binding,
        MfaOperation operation,
        string state,
        CancellationToken cancellationToken)
    {
        if (await store.FindAccountAsync(accountId, cancellationToken) is not { Active: true } account)
        {
            return null;
        }

        var identifier = OpaqueToken.Generate();
        OpaqueToken.TryHash(identifier, out var key);
        await store.SaveChallengeAsync(
            MfaChallenge.Ceremony(
                key!,
                accountId,
                MfaChallengePurpose.PasskeyAssertion,
                binding,
                state,
                account.SecurityStamp,
                clock.GetUtcNow(),
                operation),
            cancellationToken);

        return identifier;
    }

    public async Task<PasskeyCeremonyState?> TakeCeremonyAsync(
        Guid accountId,
        byte[] binding,
        MfaOperation operation,
        string? identifier,
        CancellationToken cancellationToken)
    {
        if (!OpaqueToken.TryHash(identifier, out var key)
            || await store.FindChallengeAsync(key, cancellationToken) is not { State: { } state } challenge
            || !challenge.IsCeremonyOf(accountId, MfaChallengePurpose.PasskeyAssertion, binding, operation))
        {
            return null;
        }

        var account = await store.FindAccountAsync(accountId, cancellationToken);

        return account is { Active: true }
            && challenge.IsValidFor(account.SecurityStamp, clock.GetUtcNow())
            && await store.TryConsumeChallengeAsync(key, cancellationToken)
                ? new PasskeyCeremonyState(state, account.SecurityStamp)
                : null;
    }

    public async Task<MfaResult> ReauthenticateAsync(
        Guid accountId,
        byte[] sessionHash,
        MfaOperation operation,
        ReauthenticationProof proof,
        CancellationToken cancellationToken)
    {
        if (await store.FindAccountAsync(accountId, cancellationToken) is not { Active: true } account)
        {
            return MfaResult.InvalidCredentials;
        }

        if (proof.Code is not null && !protector.IsAvailable)
        {
            return MfaStatus.Unavailable;
        }

        if (proof.Passkey is null && !await TryReserveAsync(accountId, cancellationToken))
        {
            return MfaResult.InvalidCredentials;
        }

        var passwordProven = false;

        if (!account.HasFactor)
        {
            if (!PasswordRules.TryNormalize(proof.Password, out _))
            {
                return MfaResult.InvalidCredentials;
            }

            using var lease = await hashing.TryEnterAsync(cancellationToken);

            if (lease is null)
            {
                return MfaStatus.Unavailable;
            }

            passwordProven = passwords.Verify(account.PasswordHash, proof.Password!) != PasswordCheck.Failed;
        }

        return await store.InAccountTransactionAsync(
            accountId,
            async () =>
            {
                var current = await store.FindAccountAsync(accountId, cancellationToken);
                var proven = current is { Active: true }
                    && current.HasFactor == account.HasFactor
                    && current.SecurityStamp == account.SecurityStamp
                    && current.PasswordHash == account.PasswordHash
                    && (proof.Passkey is null || proof.CeremonyStamp == current.SecurityStamp)
                    && await store.TryHoldSessionAsync(
                        accountId,
                        sessionHash,
                        current.RequiresSecondFactor,
                        clock.GetUtcNow(),
                        cancellationToken)
                    && (current.HasFactor
                        ? await ProveFactorAsync(accountId, proof, cancellationToken)
                        : passwordProven);

                if (!proven)
                {
                    return (false, MfaResult.InvalidCredentials);
                }

                await store.ReleaseAttemptAsync(accountId, cancellationToken);
                await store.SaveChallengeAsync(
                    MfaChallenge.StepUp(
                        accountId, operation, sessionHash, current!.SecurityStamp, clock.GetUtcNow()),
                    cancellationToken);

                return (true, MfaResult.Done);
            },
            cancellationToken);
    }

    public Task<MfaResult> RemoveTotpAsync(
        Guid accountId,
        byte[] sessionHash,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            accountId,
            sessionHash,
            MfaOperation.RemoveTotp,
            MfaAuditAction.TotpRemoved,
            async account =>
            {
                if (!account.HasTotp)
                {
                    return MfaStatus.NotFound;
                }

                if (account.IsAdministrator && account.Passkeys == 0)
                {
                    return MfaStatus.LastFactor;
                }

                await store.DeleteTotpAsync(accountId, cancellationToken);
                await DiscardCodesWithoutFactorAsync(accountId, cancellationToken);

                return MfaResult.Done;
            },
            cancellationToken);

    public Task<MfaResult> RemovePasskeyAsync(
        Guid accountId,
        byte[] sessionHash,
        byte[] credentialId,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            accountId,
            sessionHash,
            MfaOperation.RemovePasskey,
            MfaAuditAction.PasskeyRemoved,
            async account =>
            {
                if (account.IsAdministrator && !account.HasTotp && account.Passkeys <= 1)
                {
                    return MfaStatus.LastFactor;
                }

                if (!await store.TryDeletePasskeyAsync(accountId, credentialId, cancellationToken))
                {
                    return MfaStatus.NotFound;
                }

                await DiscardCodesWithoutFactorAsync(accountId, cancellationToken);

                return MfaResult.Done;
            },
            cancellationToken);

    public Task<MfaResult> RegenerateRecoveryCodesAsync(
        Guid accountId,
        byte[] sessionHash,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            accountId,
            sessionHash,
            MfaOperation.RegenerateRecoveryCodes,
            MfaAuditAction.RecoveryCodesRegenerated,
            async account =>
            {
                if (!account.HasFactor)
                {
                    return MfaStatus.NotFound;
                }

                var codes = RecoveryCodeSet.Generate();
                await store.ReplaceRecoveryCodesAsync(accountId, codes.Hashes, cancellationToken);

                return new MfaResult(MfaStatus.Done) { RecoveryCodes = codes.Codes };
            },
            cancellationToken);

    public Task RefuseAsync(MfaAuditAction action) =>
        new MfaOperationAudit(store, clock, action).RefuseUnstartedAsync();

    public Task RefuseThrottledAsync(MfaAuditAction action) =>
        new MfaOperationAudit(store, clock, action).RefuseUnstartedOnceAsync();

    private async Task<bool> ProveFactorAsync(
        Guid accountId,
        ReauthenticationProof proof,
        CancellationToken cancellationToken)
    {
        if (proof.Passkey is not null)
        {
            return await store.TryUpdatePasskeyAsync(accountId, proof.Passkey, cancellationToken);
        }

        if (proof.RecoveryCode is not null)
        {
            return RecoveryCode.TryHash(proof.RecoveryCode, out var hash)
                && await store.TryConsumeRecoveryCodeAsync(accountId, hash, cancellationToken);
        }

        var now = clock.GetUtcNow();
        var factor = await store.FindTotpAsync(accountId, cancellationToken);

        if (proof.Code is null || factor?.ConfirmedAt is null)
        {
            return false;
        }

        var secret = protector.Unprotect(accountId, new ProtectedSecret(factor.Nonce, factor.Ciphertext, factor.Tag));

        return secret is not null
            && Totp.TryMatch(secret, proof.Code, now, factor.LastAcceptedStep, out var step)
            && await store.TryAcceptTotpStepAsync(accountId, step, now, cancellationToken);
    }

    private async Task DiscardCodesWithoutFactorAsync(Guid accountId, CancellationToken cancellationToken)
    {
        if (await store.FindAccountAsync(accountId, cancellationToken) is { HasFactor: false })
        {
            await store.ReplaceRecoveryCodesAsync(accountId, [], cancellationToken);
        }
    }

    private async Task<MfaResult> ChangeAsync(
        Guid accountId,
        byte[] sessionHash,
        MfaOperation operation,
        MfaAuditAction action,
        Func<MfaAccount, Task<MfaResult>> apply,
        CancellationToken cancellationToken)
    {
        var audit = new MfaOperationAudit(store, clock, action);
        await audit.StartAsync();

        var outcome = await audit.GuardAsync(
            () => store.InAccountTransactionAsync(
                accountId,
                async () =>
                {
                    var now = clock.GetUtcNow();
                    var account = await store.FindAccountAsync(accountId, cancellationToken);
                    var grant = await store.FindBoundChallengeAsync(
                        accountId, MfaChallengePurpose.StepUp, sessionHash, operation, cancellationToken);

                    if (account is not { Active: true }
                        || !await store.TryHoldSessionAsync(
                            accountId, sessionHash, account.RequiresSecondFactor, now, cancellationToken)
                        || grant is null
                        || !grant.IsValidFor(account.SecurityStamp, now)
                        || !await store.TryConsumeChallengeAsync(grant.TokenHash, cancellationToken))
                    {
                        return (false, new MfaResult(MfaStatus.ReauthenticationRequired));
                    }

                    var result = await apply(account);

                    if (result.Status == MfaStatus.Done)
                    {
                        await audit.AppliedAsync();
                        await store.DeleteChallengesAsync(accountId, cancellationToken);
                    }
                    else
                    {
                        await audit.RefusedAsync();
                    }

                    return (true, result);
                },
                cancellationToken));

        if (outcome.Status == MfaStatus.ReauthenticationRequired)
        {
            await audit.RefusedAsync();
        }

        return outcome;
    }
}
