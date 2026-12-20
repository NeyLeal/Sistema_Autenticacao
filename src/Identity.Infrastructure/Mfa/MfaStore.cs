using Identity.Application.Mfa;
using Identity.Domain.Accounts;
using Identity.Domain.Mfa;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Infrastructure.Mfa;

internal sealed class MfaStore(AuthDbContext database, ILookupNormalizer normalizer, TimeProvider clock) : IMfaStore
{
    public Task<T> InAccountTransactionAsync<T>(
        Guid accountId,
        Func<Task<(bool Commit, T Result)>> work,
        CancellationToken cancellationToken) =>
        database.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            database.ChangeTracker.Clear();

            try
            {
                await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
                var version = Guid.NewGuid().ToString();
                await database.Users
                    .Where(account => account.Id == accountId)
                    .ExecuteUpdateAsync(
                        setters => setters.SetProperty(account => account.ConcurrencyStamp, version),
                        cancellationToken);
                var (commit, result) = await work();

                if (commit)
                {
                    await transaction.CommitAsync(cancellationToken);
                }

                return result;
            }
            finally
            {
                database.ChangeTracker.Clear();
            }
        });

    public Task<MfaAccount?> FindAccountAsync(Guid accountId, CancellationToken cancellationToken) =>
        SelectAccountAsync(database.Users.Where(account => account.Id == accountId), cancellationToken);

    public Task<MfaAccount?> FindAccountByEmailAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = normalizer.NormalizeEmail(email);

        return SelectAccountAsync(
            database.Users.Where(account => account.NormalizedEmail == normalized),
            cancellationToken);
    }

    public async Task<bool> TryHoldSessionAsync(
        Guid accountId,
        byte[] sessionHash,
        bool requiresSecondFactor,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var idleSince = now - AccountSession.IdleLifetime;
        var held = await database.Sessions
            .Where(session => session.TokenHash == sessionHash
                && session.AccountId == accountId
                && session.ExpiresAt > now
                && session.LastUsedAt > idleSince)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(session => session.LastUsedAt, now),
                cancellationToken);

        if (held != 1)
        {
            return false;
        }

        var methods = await database.Sessions
            .Where(session => session.TokenHash == sessionHash)
            .Select(session => session.Methods)
            .SingleAsync(cancellationToken);

        return SecondFactorPolicy.IsSatisfied(methods, requiresSecondFactor);
    }

    public Task<MfaChallenge?> FindChallengeAsync(byte[] tokenHash, CancellationToken cancellationToken) =>
        database.MfaChallenges
            .AsNoTracking()
            .SingleOrDefaultAsync(challenge => challenge.TokenHash == tokenHash, cancellationToken);

    public Task<MfaChallenge?> FindBoundChallengeAsync(
        Guid accountId,
        MfaChallengePurpose purpose,
        byte[] binding,
        MfaOperation operation,
        CancellationToken cancellationToken) =>
        database.MfaChallenges
            .AsNoTracking()
            .Where(challenge => challenge.AccountId == accountId
                && challenge.Purpose == purpose
                && challenge.Binding == binding
                && challenge.Operation == operation)
            .OrderByDescending(challenge => challenge.CreatedAt)
            .FirstOrDefaultAsync(cancellationToken);

    public async Task SaveChallengeAsync(MfaChallenge challenge, CancellationToken cancellationToken)
    {
        await database.InTransactionAsync(
            async () =>
            {
                if (challenge.Binding is { } binding)
                {
                    await database.RefuseAndDeleteChallengesAsync(
                        database.MfaChallenges.Where(existing => existing.AccountId == challenge.AccountId
                            && existing.Purpose == challenge.Purpose
                            && existing.Binding == binding
                            && existing.Operation == challenge.Operation),
                        challenge.CreatedAt,
                        cancellationToken);
                }

                database.MfaChallenges.Add(challenge);
                await SaveAsync(cancellationToken);
            },
            cancellationToken);
    }

    public async Task<bool> TryConsumeChallengeAsync(byte[] tokenHash, CancellationToken cancellationToken) =>
        await database.MfaChallenges
            .Where(challenge => challenge.TokenHash == tokenHash)
            .ExecuteDeleteAsync(cancellationToken) == 1;

    public Task DeleteChallengesAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.InTransactionAsync(
            async () =>
            {
                await database.RefuseAndDeleteChallengesAsync(
                    database.MfaChallenges.Where(challenge => challenge.AccountId == accountId),
                    clock.GetUtcNow(),
                    cancellationToken);
                await database.RefuseAndDeletePendingTotpAsync(
                    database.TotpFactors.Where(factor => factor.AccountId == accountId),
                    clock.GetUtcNow(),
                    cancellationToken);
            },
            cancellationToken);

    public Task EndBoundEnrollmentsAsync(byte[] binding, CancellationToken cancellationToken) =>
        database.CloseEnrollmentsBoundToAsync(binding, clock.GetUtcNow(), cancellationToken);

    public Task ReleaseAttemptAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.Users
            .Where(account => account.Id == accountId)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(
                        account => account.AccessFailedCount,
                        account => account.AccessFailedCount > 0 ? account.AccessFailedCount - 1 : 0)
                    .SetProperty(
                        account => account.LockoutEnd,
                        account => account.AccessFailedCount - 1 < LockoutPolicy.MaximumFailures
                            ? null
                            : account.LockoutEnd),
                cancellationToken);

    public Task ResetAttemptsAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.Users
            .Where(account => account.Id == accountId)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(account => account.AccessFailedCount, 0)
                    .SetProperty(account => account.LockoutEnd, (DateTimeOffset?)null),
                cancellationToken);

    public Task RotateSecurityStampAsync(Guid accountId, CancellationToken cancellationToken)
    {
        var stamp = Guid.NewGuid().ToString("N");

        return database.Users
            .Where(account => account.Id == accountId)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(account => account.SecurityStamp, stamp),
                cancellationToken);
    }

    public Task<TotpFactor?> FindTotpAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.TotpFactors
            .AsNoTracking()
            .SingleOrDefaultAsync(factor => factor.AccountId == accountId, cancellationToken);

    public async Task ReplaceTotpAsync(TotpFactor factor, CancellationToken cancellationToken)
    {
        await DeleteTotpAsync(factor.AccountId, cancellationToken);
        database.TotpFactors.Add(factor);
        await SaveAsync(cancellationToken);
    }

    public async Task<bool> TryAcceptTotpStepAsync(
        Guid accountId,
        long timeStep,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        DateTimeOffset? confirmedAt = now;

        return await database.TotpFactors
            .Where(factor => factor.AccountId == accountId
                && (factor.LastAcceptedStep == null || factor.LastAcceptedStep < timeStep))
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(factor => factor.ConfirmedAt, factor => factor.ConfirmedAt ?? confirmedAt)
                    .SetProperty(factor => factor.LastAcceptedStep, timeStep),
                cancellationToken) == 1;
    }

    public Task DeleteTotpAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.InTransactionAsync(
            async () =>
            {
                await database.RefuseAndDeletePendingTotpAsync(
                    database.TotpFactors.Where(factor => factor.AccountId == accountId),
                    clock.GetUtcNow(),
                    cancellationToken);
                await database.TotpFactors
                    .Where(factor => factor.AccountId == accountId && factor.ConfirmedAt != null)
                    .ExecuteDeleteAsync(cancellationToken);
            },
            cancellationToken);

    public async Task<bool> TryConsumeRecoveryCodeAsync(
        Guid accountId,
        byte[] codeHash,
        CancellationToken cancellationToken) =>
        await database.RecoveryCodes
            .Where(code => code.AccountId == accountId && code.CodeHash == codeHash)
            .ExecuteDeleteAsync(cancellationToken) == 1;

    public async Task ReplaceRecoveryCodesAsync(
        Guid accountId,
        IReadOnlyCollection<byte[]> codeHashes,
        CancellationToken cancellationToken)
    {
        await database.RecoveryCodes
            .Where(code => code.AccountId == accountId)
            .ExecuteDeleteAsync(cancellationToken);
        database.RecoveryCodes.AddRange(codeHashes.Select(hash => new AccountRecoveryCode(accountId, hash)));
        await SaveAsync(cancellationToken);
    }

    public Task<int> CountRecoveryCodesAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.RecoveryCodes.CountAsync(code => code.AccountId == accountId, cancellationToken);

    public async Task<IReadOnlyList<PasskeyData>> ListPasskeysAsync(
        Guid accountId,
        CancellationToken cancellationToken)
    {
        var passkeys = await database.Passkeys
            .AsNoTracking()
            .Where(passkey => passkey.UserId == accountId)
            .ToListAsync(cancellationToken);

        return [.. passkeys.Select(ToData).OrderBy(passkey => passkey.CreatedAt)];
    }

    public Task<bool> CredentialExistsAsync(byte[] credentialId, CancellationToken cancellationToken) =>
        database.Passkeys.AnyAsync(passkey => passkey.CredentialId == credentialId, cancellationToken);

    public async Task AddPasskeyAsync(Guid accountId, PasskeyData passkey, CancellationToken cancellationToken)
    {
        database.Passkeys.Add(new IdentityUserPasskey<Guid>
        {
            UserId = accountId,
            CredentialId = passkey.CredentialId,
            Data = new IdentityPasskeyData
            {
                PublicKey = passkey.PublicKey,
                CreatedAt = passkey.CreatedAt,
                SignCount = passkey.SignCount,
                Transports = passkey.Transports,
                IsUserVerified = passkey.IsUserVerified,
                IsBackupEligible = passkey.IsBackupEligible,
                IsBackedUp = passkey.IsBackedUp,
                AttestationObject = passkey.AttestationObject,
                ClientDataJson = passkey.ClientDataJson,
                Name = passkey.Name
            }
        });
        await SaveAsync(cancellationToken);
    }

    public async Task<bool> TryUpdatePasskeyAsync(
        Guid accountId,
        PasskeyData passkey,
        CancellationToken cancellationToken)
    {
        var stored = await database.Passkeys.SingleOrDefaultAsync(
            existing => existing.UserId == accountId && existing.CredentialId == passkey.CredentialId,
            cancellationToken);

        if (stored is null)
        {
            return false;
        }

        stored.Data.SignCount = passkey.SignCount;
        stored.Data.IsBackedUp = passkey.IsBackedUp;
        stored.Data.IsUserVerified = passkey.IsUserVerified;
        await SaveAsync(cancellationToken);

        return true;
    }

    public async Task<bool> TryDeletePasskeyAsync(
        Guid accountId,
        byte[] credentialId,
        CancellationToken cancellationToken) =>
        await database.Passkeys
            .Where(passkey => passkey.UserId == accountId && passkey.CredentialId == credentialId)
            .ExecuteDeleteAsync(cancellationToken) == 1;

    public async Task SaveRecoveryAsync(MfaRecovery recovery, CancellationToken cancellationToken)
    {
        await DeleteRecoveryAsync(recovery.AccountId, cancellationToken);
        database.MfaRecoveries.Add(recovery);
        await SaveAsync(cancellationToken);
    }

    public async Task<bool> TryConsumeRecoveryAsync(
        Guid accountId,
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        DateTimeOffset? consumedAt = now;

        return await database.MfaRecoveries
            .Where(recovery => recovery.AccountId == accountId
                && recovery.TokenHash == tokenHash
                && recovery.ConsumedAt == null
                && recovery.ExpiresAt > now)
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(recovery => recovery.ConsumedAt, consumedAt),
                cancellationToken) == 1;
    }

    public Task<Guid?> FindRecoveryCorrelationAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.MfaRecoveries
            .Where(recovery => recovery.AccountId == accountId)
            .Select(recovery => (Guid?)recovery.CorrelationId)
            .SingleOrDefaultAsync(cancellationToken);

    public Task<Guid?> FindRedeemableRecoveryCorrelationAsync(
        Guid accountId,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        database.MfaRecoveries
            .Where(recovery => recovery.AccountId == accountId
                && recovery.ConsumedAt == null
                && recovery.ExpiresAt > now)
            .Select(recovery => (Guid?)recovery.CorrelationId)
            .SingleOrDefaultAsync(cancellationToken);

    public Task DeleteRecoveryAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.MfaRecoveries
            .Where(recovery => recovery.AccountId == accountId)
            .ExecuteDeleteAsync(cancellationToken);

    public async Task OpenSessionAsync(
        AccountSession session,
        byte[]? replacedTokenHash,
        CancellationToken cancellationToken)
    {
        if (replacedTokenHash is not null)
        {
            await database.EndSessionAsync(replacedTokenHash, clock.GetUtcNow(), cancellationToken);
        }

        database.Sessions.Add(session);
        await SaveAsync(cancellationToken);
    }

    public Task DeleteSessionsAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.Sessions
            .Where(session => session.AccountId == accountId)
            .ExecuteDeleteAsync(cancellationToken);

    public async Task RevokeGrantsAsync(Guid personId, CancellationToken cancellationToken)
    {
        var subject = personId.ToString();
        await database.Set<OpenIddictEntityFrameworkCoreAuthorization<Guid>>()
            .Where(authorization => authorization.Subject == subject)
            .ExecuteUpdateAsync(
                update => update.SetProperty(authorization => authorization.Status, Statuses.Revoked),
                cancellationToken);
        await database.Set<OpenIddictEntityFrameworkCoreToken<Guid>>()
            .Where(token => token.Subject == subject)
            .ExecuteUpdateAsync(
                update => update.SetProperty(token => token.Status, Statuses.Revoked),
                cancellationToken);
    }

    public async Task RecordAsync(
        IReadOnlyCollection<MfaAuditEvent> auditEvents,
        CancellationToken cancellationToken)
    {
        database.MfaAuditEvents.AddRange(auditEvents);

        try
        {
            await database.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException)
        {
            database.ChangeTracker.Clear();
            var identities = auditEvents.Select(auditEvent => auditEvent.Id).ToList();

            if (await database.MfaAuditEvents.CountAsync(
                    stored => identities.Contains(stored.Id), cancellationToken) != identities.Count)
            {
                throw;
            }
        }
        finally
        {
            database.ChangeTracker.Clear();
        }
    }

    public async Task DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        var abandoned = now - TotpFactor.EnrollmentLifetime;
        await database.CloseEnrollmentsBoundToAsync(
            database.MfaChallenges
                .Where(challenge => challenge.ExpiresAt <= now && challenge.Purpose == MfaChallengePurpose.Enrollment)
                .Select(challenge => challenge.TokenHash),
            now,
            cancellationToken);
        await database.RefuseAndDeleteChallengesAsync(
            database.MfaChallenges.Where(challenge => challenge.ExpiresAt <= now),
            now,
            cancellationToken);
        await database.RefuseAndDeletePendingTotpAsync(
            database.TotpFactors.Where(factor => factor.ConfirmedAt == null && factor.CreatedAt <= abandoned),
            now,
            cancellationToken);
        await database.Database.ExecuteSqlRawAsync("EXEC audit.DeleteExpiredMfaAuditEvents", cancellationToken);
    }

    private async Task<MfaAccount?> SelectAccountAsync(
        IQueryable<Infrastructure.Accounts.Account> accounts,
        CancellationToken cancellationToken)
    {
        var found = await accounts
            .Select(account => new
            {
                account.Id,
                account.PersonId,
                account.Email,
                account.SecurityStamp,
                account.PasswordHash,
                account.Status,
                Administrator = database.Memberships.Any(membership => membership.AccountId == account.Id
                    && membership.IsAdministrator),
                HasTotp = database.TotpFactors.Any(factor => factor.AccountId == account.Id
                    && factor.ConfirmedAt != null),
                Passkeys = database.Passkeys.Count(passkey => passkey.UserId == account.Id),
                Recovery = database.MfaRecoveries.Any(recovery => recovery.AccountId == account.Id)
            })
            .AsNoTracking()
            .SingleOrDefaultAsync(cancellationToken);

        return found is null
            ? null
            : new MfaAccount(
                found.Id,
                found.PersonId,
                found.Email!,
                found.SecurityStamp ?? string.Empty,
                found.PasswordHash,
                found.Status == AccountStatus.Active,
                found.Administrator,
                found.HasTotp,
                found.Passkeys,
                found.Recovery);
    }

    private static PasskeyData ToData(IdentityUserPasskey<Guid> passkey) =>
        new(
            passkey.CredentialId,
            passkey.Data.PublicKey,
            passkey.Data.CreatedAt,
            passkey.Data.SignCount,
            passkey.Data.Transports ?? [],
            passkey.Data.IsUserVerified,
            passkey.Data.IsBackupEligible,
            passkey.Data.IsBackedUp,
            passkey.Data.AttestationObject,
            passkey.Data.ClientDataJson,
            passkey.Data.Name);

    private async Task SaveAsync(CancellationToken cancellationToken)
    {
        await database.SaveChangesAsync(cancellationToken);
        database.ChangeTracker.Clear();
    }
}
