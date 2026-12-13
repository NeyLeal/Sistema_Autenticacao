using Identity.Application.Oidc;
using Identity.Domain.Oidc;
using Identity.Infrastructure.Persistence;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Infrastructure.Oidc;

internal sealed class OidcKeyStore(AuthDbContext database) : IOidcKeyStore
{
    private const int DuplicateKeyInUniqueIndex = 2601;
    private const int DuplicateKeyInConstraint = 2627;
    private const int ReplacementAttempts = 3;

    private static readonly TimeSpan ReplacementWait = TimeSpan.FromSeconds(25);

    public async Task<bool> AnyAsync(CancellationToken cancellationToken) =>
        await database.OidcKeyStates.AnyAsync(cancellationToken)
        || await database.OidcKeys.AnyAsync(cancellationToken);

    public async Task<OidcKeySet> LoadAsync(CancellationToken cancellationToken)
    {
        var state = await database.OidcKeyStates.AsNoTracking().SingleOrDefaultAsync(cancellationToken);
        var keys = await database.OidcKeys.AsNoTracking().ToListAsync(cancellationToken);

        return new OidcKeySet(state?.Generation, keys);
    }

    public async Task<bool> TryAddGenerationAsync(
        int? previousGeneration,
        IReadOnlyList<OidcKey> keys,
        CancellationToken cancellationToken)
    {
        try
        {
            return await database.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
            {
                database.ChangeTracker.Clear();
                await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
                var generation = keys.Max(key => key.Generation);

                if (previousGeneration is null)
                {
                    database.OidcKeyStates.Add(new OidcKeyState(generation));
                }
                else if (await database.OidcKeyStates
                    .Where(state => state.Generation == previousGeneration)
                    .ExecuteUpdateAsync(
                        update => update.SetProperty(state => state.Generation, generation),
                        cancellationToken) == 0)
                {
                    return false;
                }

                database.OidcKeys.AddRange(keys);
                await database.SaveChangesAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
                return true;
            });
        }
        catch (DbUpdateException exception) when (IsDuplicate(exception))
        {
            return false;
        }
        finally
        {
            database.ChangeTracker.Clear();
        }
    }

    public async Task DiscardMaterialAsync(IReadOnlyCollection<Guid> ids, CancellationToken cancellationToken) =>
        await database.OidcKeys
            .Where(key => ids.Contains(key.Id))
            .ExecuteUpdateAsync(
                update => update
                    .SetProperty(key => key.Nonce, (byte[]?)null)
                    .SetProperty(key => key.Ciphertext, (byte[]?)null)
                    .SetProperty(key => key.Tag, (byte[]?)null),
                cancellationToken);

    public async Task ReplaceAllAsync(
        Func<OidcKeySet, IReadOnlyList<OidcKey>> createReplacements,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await database.Database.CreateExecutionStrategy().ExecuteAsync(
                    () => ReplaceOnceAsync(createReplacements, now, cancellationToken));
                return;
            }
            catch (DbUpdateException exception) when (IsDuplicate(exception) && attempt < ReplacementAttempts)
            {
                database.ChangeTracker.Clear();
            }
        }
    }

    private async Task ReplaceOnceAsync(
        Func<OidcKeySet, IReadOnlyList<OidcKey>> createReplacements,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        database.ChangeTracker.Clear();
        await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
        await database.Database.ExecuteSqlRawAsync(
            OidcKeyGate.Acquire,
            OidcKeyGate.Parameters("Exclusive", ReplacementWait),
            cancellationToken);
        var current = await LoadAsync(cancellationToken);
        var replacements = createReplacements(current);
        var generation = replacements.Max(key => key.Generation);

        await database.OidcKeys
            .Where(key => key.RevokedAt == null)
            .ExecuteUpdateAsync(
                update => update
                    .SetProperty(key => key.RevokedAt, now)
                    .SetProperty(key => key.Nonce, (byte[]?)null)
                    .SetProperty(key => key.Ciphertext, (byte[]?)null)
                    .SetProperty(key => key.Tag, (byte[]?)null),
                cancellationToken);
        await database.Set<OpenIddictEntityFrameworkCoreAuthorization<Guid>>()
            .ExecuteUpdateAsync(
                update => update.SetProperty(authorization => authorization.Status, Statuses.Revoked),
                cancellationToken);
        await database.Set<OpenIddictEntityFrameworkCoreToken<Guid>>()
            .ExecuteUpdateAsync(
                update => update.SetProperty(token => token.Status, Statuses.Revoked),
                cancellationToken);

        if (current.ProvisionedGeneration is null)
        {
            database.OidcKeyStates.Add(new OidcKeyState(generation));
        }
        else
        {
            await database.OidcKeyStates.ExecuteUpdateAsync(
                update => update.SetProperty(state => state.Generation, generation),
                cancellationToken);
        }

        database.OidcKeys.AddRange(replacements);
        await database.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        database.ChangeTracker.Clear();
    }

    private static bool IsDuplicate(DbUpdateException exception) =>
        exception.InnerException is SqlException { Number: DuplicateKeyInUniqueIndex or DuplicateKeyInConstraint };
}
