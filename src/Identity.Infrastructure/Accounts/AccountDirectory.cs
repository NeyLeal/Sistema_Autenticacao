using Identity.Application.Accounts;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Accounts;

internal sealed class AccountDirectory(AuthDbContext database, ILookupNormalizer normalizer) : IAccountDirectory
{
    public Task<bool> ExistsAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = normalizer.NormalizeEmail(email);

        return database.Users.AnyAsync(account => account.NormalizedEmail == normalized, cancellationToken);
    }
}
