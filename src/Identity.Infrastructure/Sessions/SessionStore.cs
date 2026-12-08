using Identity.Application.Sessions;
using Identity.Domain.Accounts;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Sessions;

internal sealed class SessionStore(AuthDbContext database) : ISessionStore
{
    public async Task<SignedInAccount?> UseAsync(
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var idleSince = now - AccountSession.IdleLifetime;
        var used = await database.Sessions
            .Where(session => session.TokenHash == tokenHash
                && session.ExpiresAt > now
                && session.LastUsedAt > idleSince
                && database.Users.Any(account => account.Id == session.AccountId
                    && account.Status == AccountStatus.Active
                    && (account.LockoutEnd == null || account.LockoutEnd <= now)))
            .ExecuteUpdateAsync(
                setters => setters.SetProperty(session => session.LastUsedAt, now),
                cancellationToken);

        if (used != 1)
        {
            return null;
        }

        return await (
            from session in database.Sessions
            where session.TokenHash == tokenHash
            join account in database.Users on session.AccountId equals account.Id
            select new SignedInAccount(
                account.Email!,
                database.Memberships.Any(membership => membership.AccountId == account.Id
                    && membership.IsAdministrator)))
            .SingleOrDefaultAsync(cancellationToken);
    }

    public Task EndAsync(byte[] tokenHash, CancellationToken cancellationToken) =>
        database.Sessions.Where(session => session.TokenHash == tokenHash).ExecuteDeleteAsync(cancellationToken);

    public Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        var idleSince = now - AccountSession.IdleLifetime;

        return database.Sessions
            .Where(session => session.ExpiresAt <= now || session.LastUsedAt <= idleSince)
            .ExecuteDeleteAsync(cancellationToken);
    }
}
