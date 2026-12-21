using System.Security.Cryptography;
using Identity.Application.Recovery;
using Identity.Domain.Accounts;
using Identity.Domain.Recovery;
using Identity.Infrastructure.Mfa;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Recovery;

internal sealed class PasswordResetStore(AuthDbContext database, ILookupNormalizer normalizer, TimeProvider clock)
    : IPasswordResetStore
{
    private const int DuplicateKeyInUniqueIndex = 2601;
    private const int DuplicateKeyInConstraint = 2627;
    private const int SecurityStampLength = 20;

    public Task<RecoverableAccount?> FindActiveAccountAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = normalizer.NormalizeEmail(email);

        return database.Users
            .Where(account => account.NormalizedEmail == normalized && account.Status == AccountStatus.Active)
            .Select(account => new RecoverableAccount(account.Id, account.Email!))
            .SingleOrDefaultAsync(cancellationToken);
    }

    public async Task<bool> TryReplaceAsync(PasswordResetToken token, CancellationToken cancellationToken)
    {
        try
        {
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
            await database.PasswordResetTokens
                .Where(current => current.AccountId == token.AccountId)
                .ExecuteDeleteAsync(cancellationToken);
            database.PasswordResetTokens.Add(token);
            await database.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);

            return true;
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqlException
        {
            Number: DuplicateKeyInUniqueIndex or DuplicateKeyInConstraint
        })
        {
            return false;
        }
        finally
        {
            database.ChangeTracker.Clear();
        }
    }

    public Task<RecoverableAccount?> FindByTokenAsync(
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        (
            from reset in database.PasswordResetTokens
            where reset.TokenHash == tokenHash && reset.ExpiresAt > now
            join account in database.Users on reset.AccountId equals account.Id
            where account.Status == AccountStatus.Active
            select new RecoverableAccount(account.Id, account.Email!))
        .SingleOrDefaultAsync(cancellationToken);

    public async Task<bool> TryResetAsync(
        Guid accountId,
        byte[] tokenHash,
        string passwordHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var securityStamp = Convert.ToHexString(RandomNumberGenerator.GetBytes(SecurityStampLength));
        var concurrencyStamp = Guid.NewGuid().ToString();

        await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
        var consumed = await database.PasswordResetTokens
            .Where(reset => reset.TokenHash == tokenHash && reset.AccountId == accountId && reset.ExpiresAt > now)
            .ExecuteDeleteAsync(cancellationToken);

        if (consumed != 1)
        {
            return false;
        }

        var changed = await database.Users
            .Where(account => account.Id == accountId && account.Status == AccountStatus.Active)
            .ExecuteUpdateAsync(
                setters => setters
                    .SetProperty(account => account.PasswordHash, passwordHash)
                    .SetProperty(account => account.SecurityStamp, securityStamp)
                    .SetProperty(account => account.ConcurrencyStamp, concurrencyStamp)
                    .SetProperty(account => account.AccessFailedCount, 0)
                    .SetProperty(account => account.LockoutEnd, (DateTimeOffset?)null),
                cancellationToken);

        if (changed != 1)
        {
            return false;
        }

        await database.Sessions
            .Where(session => session.AccountId == accountId)
            .ExecuteDeleteAsync(cancellationToken);
        await database.RefuseAndDeleteChallengesAsync(
            database.MfaChallenges.Where(challenge => challenge.AccountId == accountId),
            clock.GetUtcNow(),
            cancellationToken);
        await database.RefuseAndDeletePendingTotpAsync(
            database.TotpFactors.Where(factor => factor.AccountId == accountId),
            clock.GetUtcNow(),
            cancellationToken);
        await transaction.CommitAsync(cancellationToken);

        return true;
    }

    public Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken) =>
        database.PasswordResetTokens.Where(reset => reset.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken);
}
