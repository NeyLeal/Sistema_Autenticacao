using Identity.Application.Accounts;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class AccountTransactionTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    [Fact]
    public async Task Create_WhenTheMembershipFails_StoresNoAccount()
    {
        var cancellation = TestContext.Current.CancellationToken;
        await using var context = database.CreateAdministrativeContext();
        await context.Organizations.ExecuteDeleteAsync(cancellation);
        await using var factory = new ApiFactory(database.ApplicationConnectionString);
        await using var scope = factory.Services.CreateAsyncScope();
        var creator = scope.ServiceProvider.GetRequiredService<IAccountCreator>();

        await Assert.ThrowsAsync<DbUpdateException>(() =>
            creator.CreateAsync("orphan@example.com", "Cavalo-Bateria-Grampo", cancellation));

        Assert.Equal(0, await context.Users.CountAsync(cancellation));
        Assert.Equal(0, await context.Memberships.CountAsync(cancellation));
    }
}
