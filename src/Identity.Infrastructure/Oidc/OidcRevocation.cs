using Identity.Application.Oidc;
using Identity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Infrastructure.Oidc;

internal sealed class OidcRevocation(AuthDbContext database) : IOidcRevocation
{
    public Task RevokeAuthorizationAsync(Guid authorizationId, CancellationToken cancellationToken) =>
        database.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            database.ChangeTracker.Clear();
            await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
            await database.Set<OpenIddictEntityFrameworkCoreAuthorization<Guid>>()
                .Where(authorization => authorization.Id == authorizationId)
                .ExecuteUpdateAsync(
                    update => update.SetProperty(authorization => authorization.Status, Statuses.Revoked),
                    cancellationToken);
            await database.Set<OpenIddictEntityFrameworkCoreToken<Guid>>()
                .Where(token => token.Authorization!.Id == authorizationId)
                .ExecuteUpdateAsync(
                    update => update.SetProperty(token => token.Status, Statuses.Revoked),
                    cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        });
}
