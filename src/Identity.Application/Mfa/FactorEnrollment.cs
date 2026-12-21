using System.Security.Cryptography;
using Identity.Application.Sessions;
using Identity.Domain.Mfa;
using Identity.Domain.Security;
using Identity.Domain.Sessions;

namespace Identity.Application.Mfa;

public sealed record MfaCaller(
    Guid AccountId,
    byte[] Binding,
    bool IsPending,
    AuthenticationMethods Methods,
    Guid? RecoveryId = null)
{
    public override string ToString() => nameof(MfaCaller);
}

public sealed record TotpEnrollment(MfaResult Result, string? Secret, string? Email, string? Ceremony = null)
{
    public override string ToString() => nameof(TotpEnrollment);
}

public sealed record PasskeyCeremonyState(
    string State,
    string SecurityStamp,
    Guid? Correlation = null,
    Guid? RecoveryId = null,
    byte[]? Key = null)
{
    public override string ToString() => nameof(PasskeyCeremonyState);
}

public sealed record PasskeyAuthorization(MfaResult Result, MfaAccount? Account, Guid Correlation, Guid? RecoveryId = null)
{
    public override string ToString() => nameof(PasskeyAuthorization);
}

public sealed class FactorEnrollment(
    IMfaStore store,
    ISignInStore attempts,
    ITotpSecretProtector protector,
    TimeProvider clock)
{
    public const int MaximumPasskeys = 10;
    public const int MaximumNameLength = 64;

    public async Task<TotpEnrollment> StartTotpAsync(MfaCaller caller, CancellationToken cancellationToken)
    {
        var audit = Audit(MfaAuditAction.TotpAdded, recoveryId: caller.RecoveryId);
        await audit.StartAsync();

        if (!protector.IsAvailable)
        {
            await audit.RefusedAsync();

            return new TotpEnrollment(MfaStatus.Unavailable, null, null);
        }

        var secret = RandomNumberGenerator.GetBytes(Totp.SecretLength);
        var identifier = OpaqueToken.Generate();
        OpaqueToken.TryHash(identifier, out var opening);

        var started = await audit.GuardAsync(
            () => store.InAccountTransactionAsync(
                caller.AccountId,
                async () =>
                {
                    var (account, refusal) = await AllowAsync(
                        caller, MfaOperation.AddTotp, consume: true, cancellationToken);

                    if (account is null || account.HasTotp)
                    {
                        return (false, new TotpEnrollment(refusal ?? MfaStatus.AlreadyEnrolled, null, null));
                    }

                    var sealedSecret = protector.Protect(account.AccountId, secret);
                    await store.ReplaceTotpAsync(
                        new TotpFactor(
                            account.AccountId,
                            sealedSecret.Nonce,
                            sealedSecret.Ciphertext,
                            sealedSecret.Tag,
                            caller.Binding,
                            opening!,
                            clock.GetUtcNow(),
                            audit.Correlation,
                            audit.RecoveryId),
                        cancellationToken);

                    return (true, new TotpEnrollment(MfaResult.Done, Base32.Encode(secret), account.Email, identifier));
                },
                cancellationToken));

        if (started.Result.Status != MfaStatus.Done)
        {
            await audit.RefusedAsync();
        }

        return started;
    }

    public async Task<MfaResult> ConfirmTotpAsync(
        MfaCaller caller,
        string? identifier,
        string? code,
        CancellationToken cancellationToken)
    {
        if (!protector.IsAvailable)
        {
            await RefuseAsync(MfaAuditAction.TotpAdded, caller.RecoveryId);

            return MfaStatus.Unavailable;
        }

        if (!OpaqueToken.TryHash(identifier, out var opening))
        {
            await RefuseAsync(MfaAuditAction.TotpAdded, caller.RecoveryId);

            return MfaResult.InvalidCredentials;
        }

        MfaOperationAudit? identified = null;
        MfaResult? outcome;

        try
        {
            outcome = await store.InAccountTransactionAsync<MfaResult?>(
                caller.AccountId,
                async () =>
                {
                    identified = null;
                    var factor = await store.FindTotpAsync(caller.AccountId, cancellationToken);

                    if (factor is null || !factor.IsOpening(opening, caller.Binding))
                    {
                        return (false, null);
                    }

                    identified = Audit(MfaAuditAction.TotpAdded, factor.CorrelationId, factor.RecoveryId);

                    return (true, await ConfirmAsync(caller, factor, code, identified, cancellationToken));
                },
                cancellationToken);
        }
        catch (Exception)
        {
            if (identified is null)
            {
                await RefuseAsync(MfaAuditAction.TotpAdded, caller.RecoveryId);
            }
            else
            {
                await identified.AttemptRefusedAsync();
            }

            throw;
        }

        if (outcome is null)
        {
            await RefuseAsync(MfaAuditAction.TotpAdded, caller.RecoveryId);

            return MfaResult.InvalidCredentials;
        }

        return outcome;
    }

    public async Task<PasskeyAuthorization> AuthorizePasskeyAsync(
        MfaCaller caller,
        CancellationToken cancellationToken)
    {
        var audit = Audit(MfaAuditAction.PasskeyAdded, recoveryId: caller.RecoveryId);
        await audit.StartAsync();

        var authorized = await audit.GuardAsync(
            () => store.InAccountTransactionAsync<(MfaResult Result, MfaAccount? Account)>(
                caller.AccountId,
                async () =>
                {
                    var (account, refusal) = await AllowAsync(
                        caller, MfaOperation.AddPasskey, consume: true, cancellationToken);

                    if (account is null || account.Passkeys >= MaximumPasskeys)
                    {
                        return (false, (refusal ?? MfaStatus.AlreadyEnrolled, null));
                    }

                    return (true, (MfaResult.Done, account));
                },
                cancellationToken));

        if (authorized.Account is null)
        {
            await audit.RefusedAsync();
        }

        return new PasskeyAuthorization(authorized.Result, authorized.Account, audit.Correlation, audit.RecoveryId);
    }

    public Task RefuseAsync(MfaAuditAction action, Guid? recoveryId) =>
        Audit(action, recoveryId: recoveryId).RefuseUnstartedAsync();

    public Task RefuseOperationAsync(MfaAuditAction action, Guid correlation, Guid? recoveryId) =>
        Audit(action, correlation, recoveryId).RefusedAsync();

    public async Task<string?> SaveCeremonyAsync(
        MfaCaller caller,
        MfaAccount account,
        string state,
        Guid correlation,
        Guid? recoveryId,
        CancellationToken cancellationToken)
    {
        var identifier = OpaqueToken.Generate();
        OpaqueToken.TryHash(identifier, out var key);

        var saved = await store.InAccountTransactionAsync(
            caller.AccountId,
            async () =>
            {
                var (current, _) = await AllowAsync(caller, MfaOperation.None, consume: false, cancellationToken);

                if (current is null || current.SecurityStamp != account.SecurityStamp)
                {
                    return (false, false);
                }

                await store.SaveChallengeAsync(
                    MfaChallenge.Ceremony(
                        key!,
                        current.AccountId,
                        MfaChallengePurpose.PasskeyRegistration,
                        caller.Binding,
                        state,
                        current.SecurityStamp,
                        clock.GetUtcNow(),
                        MfaOperation.None,
                        correlation,
                        recoveryId),
                    cancellationToken);

                return (true, true);
            },
            cancellationToken);

        if (saved)
        {
            return identifier;
        }

        await RefuseOperationAsync(MfaAuditAction.PasskeyAdded, correlation, recoveryId);

        return null;
    }

    public async Task<PasskeyCeremonyState?> OpenCeremonyAsync(
        MfaCaller caller,
        string? identifier,
        CancellationToken cancellationToken)
    {
        MfaChallenge? identified = null;

        try
        {
            if (OpaqueToken.TryHash(identifier, out var key)
                && await store.FindChallengeAsync(key, cancellationToken)
                    is { State: { } state, CorrelationId: { } correlation } challenge
                && challenge.IsCeremonyOf(
                    caller.AccountId, MfaChallengePurpose.PasskeyRegistration, caller.Binding, MfaOperation.None))
            {
                identified = challenge;
                var account = await store.FindAccountAsync(caller.AccountId, cancellationToken);

                if (account is { Active: true } && challenge.IsValidFor(account.SecurityStamp, clock.GetUtcNow()))
                {
                    return new PasskeyCeremonyState(
                        state, account.SecurityStamp, correlation, challenge.RecoveryId, key);
                }

                if (await CloseCeremonyAsync(caller.AccountId, key))
                {
                    return null;
                }
            }
        }
        catch (Exception)
        {
            if (identified is null)
            {
                await RefuseAsync(MfaAuditAction.PasskeyAdded, caller.RecoveryId);
            }
            else
            {
                await Audit(MfaAuditAction.PasskeyAdded, identified.CorrelationId, identified.RecoveryId)
                    .AttemptRefusedAsync();
            }

            throw;
        }

        await RefuseAsync(MfaAuditAction.PasskeyAdded, caller.RecoveryId);

        return null;
    }

    public Task<bool> CloseCeremonyAsync(Guid accountId, byte[] key) =>
        store.InAccountTransactionAsync(
            accountId,
            async () =>
            {
                if (await store.FindChallengeAsync(key, CancellationToken.None)
                        is not { CorrelationId: { } correlation } challenge
                    || !await store.TryConsumeChallengeAsync(key, CancellationToken.None))
                {
                    return (false, false);
                }

                await RefuseOperationAsync(MfaAuditAction.PasskeyAdded, correlation, challenge.RecoveryId);

                return (true, true);
            },
            CancellationToken.None);

    public async Task<MfaResult> AddPasskeyAsync(
        MfaCaller caller,
        PasskeyData? verified,
        PasskeyCeremonyState ceremony,
        CancellationToken cancellationToken)
    {
        var key = ceremony.Key!;
        var audit = Audit(MfaAuditAction.PasskeyAdded, ceremony.Correlation, ceremony.RecoveryId);
        MfaResult? outcome;

        try
        {
            outcome = await store.InAccountTransactionAsync<MfaResult?>(
                caller.AccountId,
                async () =>
                {
                    if (await store.FindChallengeAsync(key, cancellationToken) is not { } challenge)
                    {
                        return (false, null);
                    }

                    var (account, refusal) = await AllowAsync(
                        caller, MfaOperation.None, consume: false, cancellationToken);

                    if (account is null)
                    {
                        await audit.AttemptRefusedAsync();

                        return (true, new MfaResult(refusal ?? MfaStatus.InvalidCredentials));
                    }

                    var usable = challenge.IsCeremonyOf(
                            account.AccountId,
                            MfaChallengePurpose.PasskeyRegistration,
                            caller.Binding,
                            MfaOperation.None)
                        && challenge.IsValidFor(account.SecurityStamp, clock.GetUtcNow());

                    if (!await store.TryConsumeChallengeAsync(key, cancellationToken))
                    {
                        return (false, null);
                    }

                    if (!usable)
                    {
                        await audit.RefusedAsync();

                        return (true, new MfaResult(MfaStatus.Rejected));
                    }

                    var result = await RegisterAsync(
                        caller, account, verified, ceremony.SecurityStamp, audit, cancellationToken);

                    if (result.Status != MfaStatus.Done)
                    {
                        await audit.RefusedAsync();
                    }

                    return (true, result);
                },
                cancellationToken);
        }
        catch (Exception)
        {
            await CloseCeremonyAsync(caller.AccountId, key);
            throw;
        }

        if (outcome is null)
        {
            await RefuseAsync(MfaAuditAction.PasskeyAdded, caller.RecoveryId);

            return MfaStatus.Rejected;
        }

        return outcome;
    }

    private async Task<MfaResult> ConfirmAsync(
        MfaCaller caller,
        TotpFactor factor,
        string? code,
        MfaOperationAudit audit,
        CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();

        if (!factor.CanBeConfirmedBy(caller.Binding, now))
        {
            await store.DeleteTotpAsync(factor.AccountId, cancellationToken);

            return MfaResult.InvalidCredentials;
        }

        var (account, refusal) = await AllowAsync(caller, MfaOperation.None, consume: false, cancellationToken);

        if (account is not null
            && protector.IsAvailable
            && await attempts.TryReserveAttemptAsync(account.AccountId, now, cancellationToken))
        {
            var secret = protector.Unprotect(
                account.AccountId,
                new ProtectedSecret(factor.Nonce, factor.Ciphertext, factor.Tag));

            if (secret is not null
                && Totp.TryMatch(secret, code, now, null, out var step)
                && await store.TryAcceptTotpStepAsync(account.AccountId, step, now, cancellationToken))
            {
                await store.ReleaseAttemptAsync(account.AccountId, cancellationToken);

                return await ActivateAsync(caller, account, AuthenticationMethods.Totp, audit, cancellationToken);
            }
        }

        await audit.AttemptRefusedAsync();

        if (account is null)
        {
            return refusal ?? MfaStatus.InvalidCredentials;
        }

        return protector.IsAvailable ? MfaResult.InvalidCredentials : MfaStatus.Unavailable;
    }

    private async Task<MfaResult> RegisterAsync(
        MfaCaller caller,
        MfaAccount account,
        PasskeyData? verified,
        string securityStamp,
        MfaOperationAudit audit,
        CancellationToken cancellationToken)
    {
        if (verified is null
            || verified.Name is { Length: > MaximumNameLength }
            || account.SecurityStamp != securityStamp
            || account.Passkeys >= MaximumPasskeys
            || await store.CredentialExistsAsync(verified.CredentialId, cancellationToken))
        {
            return MfaStatus.Rejected;
        }

        if (!account.HasFactor)
        {
            if (!await attempts.TryReserveAttemptAsync(account.AccountId, clock.GetUtcNow(), cancellationToken))
            {
                return MfaResult.InvalidCredentials;
            }

            await store.ReleaseAttemptAsync(account.AccountId, cancellationToken);
        }

        await store.AddPasskeyAsync(account.AccountId, verified, cancellationToken);

        return await ActivateAsync(caller, account, AuthenticationMethods.Passkey, audit, cancellationToken);
    }

    private MfaOperationAudit Audit(MfaAuditAction action, Guid? correlation = null, Guid? recoveryId = null) =>
        new(store, clock, action, correlation, recoveryId);

    private async Task<(MfaAccount? Account, MfaStatus? Refusal)> AllowAsync(
        MfaCaller caller,
        MfaOperation operation,
        bool consume,
        CancellationToken cancellationToken)
    {
        var account = await store.FindAccountAsync(caller.AccountId, cancellationToken);

        if (account is not { Active: true })
        {
            return (null, MfaStatus.InvalidCredentials);
        }

        if (caller.IsPending)
        {
            var challenge = await store.FindChallengeAsync(caller.Binding, cancellationToken);

            return challenge is { Purpose: MfaChallengePurpose.Enrollment }
                && challenge.AccountId == account.AccountId
                && challenge.IsValidFor(account.SecurityStamp, clock.GetUtcNow())
                && !account.HasFactor
                && challenge.RecoveryId == caller.RecoveryId
                && challenge.RecoveryId == await store.FindRecoveryCorrelationAsync(
                    account.AccountId, cancellationToken)
                    ? (account, null)
                    : (null, MfaStatus.InvalidCredentials);
        }

        if (!await store.TryHoldSessionAsync(
            account.AccountId,
            caller.Binding,
            account.RequiresSecondFactor,
            clock.GetUtcNow(),
            cancellationToken))
        {
            return (null, MfaStatus.InvalidCredentials);
        }

        if (!consume)
        {
            return (account, null);
        }

        var grant = await store.FindBoundChallengeAsync(
            account.AccountId,
            MfaChallengePurpose.StepUp,
            caller.Binding,
            operation,
            cancellationToken);

        return grant is not null
            && grant.IsValidFor(account.SecurityStamp, clock.GetUtcNow())
            && await store.TryConsumeChallengeAsync(grant.TokenHash, cancellationToken)
                ? (account, null)
                : (null, MfaStatus.ReauthenticationRequired);
    }

    private async Task<MfaResult> ActivateAsync(
        MfaCaller caller,
        MfaAccount account,
        AuthenticationMethods method,
        MfaOperationAudit audit,
        CancellationToken cancellationToken)
    {
        var now = clock.GetUtcNow();
        await audit.AppliedAsync();
        await store.DeleteChallengesAsync(account.AccountId, cancellationToken);

        if (account.HasFactor)
        {
            return MfaResult.Done;
        }

        var codes = RecoveryCodeSet.Generate();
        await store.ReplaceRecoveryCodesAsync(account.AccountId, codes.Hashes, cancellationToken);

        if (audit.RecoveryId is not null)
        {
            await store.DeleteRecoveryAsync(account.AccountId, cancellationToken);
        }

        var token = OpaqueToken.Generate();
        OpaqueToken.TryHash(token, out var hash);
        await store.DeleteSessionsAsync(account.AccountId, cancellationToken);
        await store.OpenSessionAsync(
            AccountSession.Open(hash!, account.AccountId, now, caller.Methods | method),
            null,
            cancellationToken);

        return new MfaResult(MfaStatus.Done) { Token = token, RecoveryCodes = codes.Codes };
    }
}

internal sealed record RecoveryCodeSet(IReadOnlyList<string> Codes, IReadOnlyCollection<byte[]> Hashes)
{
    public override string ToString() => nameof(RecoveryCodeSet);

    public static RecoveryCodeSet Generate()
    {
        var codes = Enumerable.Range(0, RecoveryCode.Count).Select(_ => RecoveryCode.Generate()).ToArray();
        var hashes = codes.Select(code => RecoveryCode.TryHash(code, out var hash) ? hash : []).ToArray();

        return new RecoveryCodeSet(codes, hashes);
    }
}
