using Identity.Domain.Organizations;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Identity.IntegrationTests;

public sealed class MigrationTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    [Fact]
    public async Task Migration_RevertsToZeroAndAppliesAgain()
    {
        var cancellation = TestContext.Current.CancellationToken;
        await using var context = database.CreateAdministrativeContext();
        var migrator = context.GetService<IMigrator>();

        Assert.False(context.Database.HasPendingModelChanges());

        await migrator.MigrateAsync(Migration.InitialDatabase, cancellation);
        Assert.Empty(await context.Database.GetAppliedMigrationsAsync(cancellation));

        await context.Database.MigrateAsync(cancellation);
        Assert.Empty(await context.Database.GetPendingMigrationsAsync(cancellation));

        var organization = Assert.Single(await context.Organizations.AsNoTracking().ToListAsync(cancellation));
        Assert.Equal(Organization.DefaultId, organization.Id);
    }
}
