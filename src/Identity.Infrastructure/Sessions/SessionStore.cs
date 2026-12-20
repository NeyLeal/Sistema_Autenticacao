using Identity.Application.Sessions;
using Identity.Domain.Accounts;
using Identity.Domain.Mfa;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Mfa;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Sessions;

internal sealed class SessionStore(AuthDbContext database, TimeProvider clock) : ISessionStore
{
    public async Task<SignedInAccount?> UseAsync(
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var idleSince = now - AccountSession.IdleLifetime;
        var current = database.Sessions.Where(session => session.TokenHash == tokenHash
            && session.ExpiresAt > now
            && session.LastUsedAt > idleSince);
        var accountId = await current
            .Select(session => (Guid?)session.AccountId)
            .SingleOrDefaultAsync(cancellationToken);

        if (accountId is null
            || !await database.Users.AnyAsync(
                account => account.Id == accountId && account.Status == AccountStatus.Active,
                cancellationToken))
        {
            return null;
        }

        var used = await current.ExecuteUpdateAsync(
            setters => setters.SetProperty(session => session.LastUsedAt, now),
            cancellationToken);

        if (used != 1)
        {
            return null;
        }

        var methods = await database.Sessions
            .Where(session => session.TokenHash == tokenHash)
            .Select(session => (AuthenticationMethods?)session.Methods)
            .SingleOrDefaultAsync(cancellationToken);

        if (methods is null)
        {
            return null;
        }

        var found = await database.Users
            .Where(account => account.Id == accountId && account.Status == AccountStatus.Active)
            .Select(account => new SignedInAccount(
                account.Id,
                account.Email!,
                database.Memberships.Any(membership => membership.AccountId == account.Id
                    && membership.IsAdministrator),
                methods.Value))
            .SingleOrDefaultAsync(cancellationToken);

        return found is not null
            && SecondFactorPolicy.IsSatisfied(
                found.Methods,
                await database.RequiresSecondFactorAsync(found.AccountId, cancellationToken))
                ? found
                : null;
    }

    public Task EndAsync(byte[] tokenHash, CancellationToken cancellationToken) =>
        database.EndSessionAsync(tokenHash, clock.GetUtcNow(), cancellationToken);

    public async Task<int> DeleteExpiredAsync(DateTimeOffset now, CancellationToken cancellationToken)
    {
        var idleSince = now - AccountSession.IdleLifetime;
        var expired = database.Sessions.Where(session => session.ExpiresAt <= now || session.LastUsedAt <= idleSince);
        var deleted = 0;

        await database.InTransactionAsync(
            async () =>
            {
                await expired.LockAsync(cancellationToken);
                await database.CloseEnrollmentsBoundToAsync(
                    expired.Select(session => session.TokenHash), now, cancellationToken);
                deleted = await expired.ExecuteDeleteAsync(cancellationToken);
            },
            cancellationToken);

        return deleted;
    }
}
