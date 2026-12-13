using Identity.Application.Oidc;
using Identity.Domain.Accounts;
using Identity.Domain.Sessions;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Oidc;

internal sealed class OidcAccounts(AuthDbContext database) : IOidcAccounts
{
    public async Task<OidcSession?> FindBySessionAsync(
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var idleSince = now - AccountSession.IdleLifetime;
        var found = await (
            from session in database.Sessions
            where session.TokenHash == tokenHash && session.ExpiresAt > now && session.LastUsedAt > idleSince
            join account in database.Users on session.AccountId equals account.Id
            where account.Status == AccountStatus.Active
                && account.EmailConfirmed
                && (account.LockoutEnd == null || account.LockoutEnd <= now)
            select new { account.PersonId, account.Email, account.SecurityStamp, session.CreatedAt })
            .AsNoTracking()
            .SingleOrDefaultAsync(cancellationToken);

        return found is null
            ? null
            : new OidcSession(
                new OidcAccount(found.PersonId, found.Email!, true, found.SecurityStamp ?? string.Empty),
                found.CreatedAt);
    }

    public async Task<Guid?> FindSessionPersonAsync(
        byte[] tokenHash,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var idleSince = now - AccountSession.IdleLifetime;

        return await (
            from session in database.Sessions
            where session.TokenHash == tokenHash && session.ExpiresAt > now && session.LastUsedAt > idleSince
            join account in database.Users on session.AccountId equals account.Id
            select (Guid?)account.PersonId)
            .SingleOrDefaultAsync(cancellationToken);
    }

    public async Task<OidcAccount?> FindEligibleAsync(
        Guid personId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var found = await database.Users
            .Where(account => account.PersonId == personId
                && account.Status == AccountStatus.Active
                && account.EmailConfirmed
                && (account.LockoutEnd == null || account.LockoutEnd <= now))
            .Select(account => new { account.PersonId, account.Email, account.SecurityStamp })
            .AsNoTracking()
            .SingleOrDefaultAsync(cancellationToken);

        return found is null
            ? null
            : new OidcAccount(found.PersonId, found.Email!, true, found.SecurityStamp ?? string.Empty);
    }
}
