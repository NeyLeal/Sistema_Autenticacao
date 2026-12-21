using Identity.Domain.Mfa;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Mfa;

internal static class SecondFactorQueries
{
    public static async Task<bool> RequiresSecondFactorAsync(
        this AuthDbContext database,
        Guid accountId,
        CancellationToken cancellationToken)
    {
        var found = await database.Users
            .Where(account => account.Id == accountId)
            .Select(account => new
            {
                Administrator = database.Memberships.Any(membership => membership.AccountId == account.Id
                    && membership.IsAdministrator),
                Factor = database.TotpFactors.Any(factor => factor.AccountId == account.Id
                        && factor.ConfirmedAt != null)
                    || database.Passkeys.Any(passkey => passkey.UserId == account.Id),
                Recovery = database.MfaRecoveries.Any(recovery => recovery.AccountId == account.Id)
            })
            .SingleOrDefaultAsync(cancellationToken);

        return found is null
            || SecondFactorPolicy.IsRequired(found.Administrator, found.Factor, found.Recovery);
    }
}
