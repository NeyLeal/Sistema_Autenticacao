using Identity.Application.Sessions;
using Identity.Domain.Accounts;
using Identity.Domain.Mfa;
using Identity.Infrastructure.Mfa;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Sessions;

internal sealed class SignInStore(AuthDbContext database, ILookupNormalizer normalizer, TimeProvider clock)
    : ISignInStore
{
    public Task<SignInCandidate?> FindAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = normalizer.NormalizeEmail(email);

        return database.Users
            .Where(account => account.NormalizedEmail == normalized)
            .Select(account => new SignInCandidate(account.Id, account.PasswordHash))
            .SingleOrDefaultAsync(cancellationToken);
    }

    public async Task<bool> TryReserveAttemptAsync(
        Guid accountId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        DateTimeOffset? lockedUntil = now + LockoutPolicy.Duration;

        return await database.Users
            .Where(account => account.Id == accountId
                && account.Status == AccountStatus.Active
                && (account.LockoutEnd == null || account.LockoutEnd <= now))
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(
                        account => account.AccessFailedCount,
                        account => account.LockoutEnd != null ? 1 : account.AccessFailedCount + 1)
                    .SetProperty(
                        account => account.LockoutEnd,
                        account => account.LockoutEnd == null
                            && account.AccessFailedCount + 1 >= LockoutPolicy.MaximumFailures
                                ? lockedUntil
                                : null),
                cancellationToken) == 1;
    }

    public async Task<bool> TryOpenPendingAsync(PendingOpening opening, CancellationToken cancellationToken)
    {
        var accountId = opening.Challenge.AccountId;
        var verifiedHash = opening.VerifiedPasswordHash;
        var storedHash = opening.UpgradedPasswordHash ?? verifiedHash;

        try
        {
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
            var unchanged = await database.Users
                .Where(account => account.Id == accountId
                    && account.Status == AccountStatus.Active
                    && account.PasswordHash == verifiedHash)
                .ExecuteUpdateAsync(
                    setters => setters
                        .SetProperty(
                            account => account.AccessFailedCount,
                            account => account.AccessFailedCount > 0 ? account.AccessFailedCount - 1 : 0)
                        .SetProperty(
                            account => account.LockoutEnd,
                            account => account.AccessFailedCount - 1 < LockoutPolicy.MaximumFailures
                                ? null
                                : account.LockoutEnd)
                        .SetProperty(account => account.PasswordHash, storedHash),
                    cancellationToken);

            if (unchanged != 1)
            {
                return false;
            }

            if (opening.ReplacedTokenHash is { } replaced)
            {
                await database.EndSessionAsync(replaced, clock.GetUtcNow(), cancellationToken);
            }

            if (opening.Challenge.Purpose == MfaChallengePurpose.Recovery)
            {
                var emission = await database.MfaRecoveries
                    .Where(recovery => recovery.AccountId == accountId)
                    .Select(recovery => (Guid?)recovery.CorrelationId)
                    .SingleOrDefaultAsync(cancellationToken);

                if (emission is not { } recoveryId)
                {
                    return false;
                }

                opening.Challenge.LinkRecovery(recoveryId);
            }

            database.MfaChallenges.Add(opening.Challenge);
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            return true;
        }
        finally
        {
            database.ChangeTracker.Clear();
        }
    }

    public async Task<SessionOpeningResult> TryOpenSessionAsync(SessionOpening opening, CancellationToken cancellationToken)
    {
        var accountId = opening.Session.AccountId;
        var verifiedHash = opening.VerifiedPasswordHash;
        var storedHash = opening.UpgradedPasswordHash ?? verifiedHash;

        try
        {
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
            var unchanged = await database.Users
                .Where(account => account.Id == accountId
                    && account.Status == AccountStatus.Active
                    && account.PasswordHash == verifiedHash)
                .ExecuteUpdateAsync(
                    setters => setters
                        .SetProperty(account => account.AccessFailedCount, 0)
                        .SetProperty(account => account.LockoutEnd, (DateTimeOffset?)null)
                        .SetProperty(account => account.PasswordHash, storedHash),
                    cancellationToken);

            if (unchanged != 1)
            {
                return SessionOpeningResult.Refused;
            }

            await HoldMembershipsAsync(accountId, cancellationToken);

            if (!SecondFactorPolicy.IsSatisfied(
                opening.Session.Methods,
                await database.RequiresSecondFactorAsync(accountId, cancellationToken)))
            {
                return SessionOpeningResult.SecondFactorRequired;
            }

            if (opening.ReplacedTokenHash is { } replaced)
            {
                await database.EndSessionAsync(replaced, clock.GetUtcNow(), cancellationToken);
            }

            database.Sessions.Add(opening.Session);
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            return SessionOpeningResult.Opened;
        }
        finally
        {
            database.ChangeTracker.Clear();
        }
    }

    private Task<int> HoldMembershipsAsync(Guid accountId, CancellationToken cancellationToken) =>
        database.Database
            .SqlQuery<int>(
                $"""
                SELECT ISNULL(MAX(CAST([IsAdministrator] AS int)), 0) AS [Value]
                FROM [auth].[OrganizationMemberships] WITH (HOLDLOCK)
                WHERE [AccountId] = {accountId}
                """)
            .SingleAsync(cancellationToken);
}
