using Identity.Application.Accounts;
using Identity.Domain.Accounts;
using Identity.Domain.Organizations;
using Identity.Infrastructure.Accounts;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.IntegrationTests;

public sealed class AccountCreationTests(DatabaseFixture database) : IClassFixture<DatabaseFixture>
{
    private const string Secret = "Cavalo-Bateria-Grampo";

    [Fact]
    public async Task Create_StoresPendingAccountWithMembershipAndProtectedSecret()
    {
        await using var factory = new ApiFactory(database.ApplicationConnectionString);

        var first = await CreateAsync(factory, "first@example.com", Secret);
        var second = await CreateAsync(factory, "second@example.com", Secret);

        Assert.True(first.Succeeded);
        Assert.Empty(first.Errors);
        var account = await FindAsync(first.Account!.AccountId);
        var other = await FindAsync(second.Account!.AccountId);
        Assert.Equal(first.Account.PersonId, account.PersonId);
        Assert.Equal(7, account.Id.Version);
        Assert.Equal(7, account.PersonId.Version);
        Assert.Equal(AccountStatus.Pending, account.Status);
        Assert.False(account.EmailConfirmed);
        Assert.True(account.LockoutEnabled);
        Assert.False(string.IsNullOrEmpty(account.SecurityStamp));
        Assert.False(string.IsNullOrEmpty(account.ConcurrencyStamp));
        Assert.Equal(TimeSpan.Zero, account.CreatedAt.Offset);
        Assert.StartsWith("$argon2id$v=19$m=19456,t=2,p=1$", account.PasswordHash, StringComparison.Ordinal);
        Assert.DoesNotContain(Secret, account.PasswordHash, StringComparison.Ordinal);
        Assert.NotEqual(account.PasswordHash, other.PasswordHash);

        await using var context = database.CreateAdministrativeContext();
        var membership = await context.Memberships.SingleAsync(
            entry => entry.AccountId == account.Id,
            TestContext.Current.CancellationToken);
        Assert.Equal(Organization.DefaultId, membership.OrganizationId);
    }

    [Theory]
    [InlineData("Ana@example.com", " ana@EXAMPLE.com ")]
    [InlineData("josé@example.com", "josé@example.com")]
    public async Task Create_EquivalentEmail_IsUnavailable(string original, string equivalent)
    {
        await using var factory = new ApiFactory(database.ApplicationConnectionString);

        var first = await CreateAsync(factory, original, Secret);
        var repeated = await CreateAsync(factory, equivalent, Secret);

        Assert.True(first.Succeeded);
        Assert.Equal([AccountError.EmailUnavailable], repeated.Errors);
    }

    [Fact]
    public async Task Create_SimultaneousSameEmail_KeepsOneAccountWithoutLeakingTheValue()
    {
        var rendezvous = new Rendezvous(participants: 2);
        await using var factory = new ApiFactory(database.ApplicationConnectionString);
        await using var racing = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddSingleton<IUserValidator<Account>>(rendezvous)));

        var results = await Task.WhenAll(
            CreateAsync(racing, "race@example.com", Secret),
            CreateAsync(racing, "RACE@example.com", Secret));

        Assert.Single(results, result => result.Succeeded);
        var refused = Assert.Single(results, result => !result.Succeeded);
        Assert.Equal([AccountError.EmailUnavailable], refused.Errors);
        Assert.Equal(1, await CountAsync("RACE@EXAMPLE.COM"));
        Assert.NotEmpty(factory.Logs.Entries);
        Assert.All(factory.Logs.Entries, entry =>
            Assert.DoesNotContain("race@example.com", entry, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("without-at-sign")]
    [InlineData("control\u0007@example.com")]
    public async Task Create_InvalidEmail_IsRefused(string? email)
    {
        await using var factory = new ApiFactory(database.ApplicationConnectionString);

        var result = await CreateAsync(factory, email, Secret);

        Assert.Equal([AccountError.InvalidEmail], result.Errors);
    }

    [Theory]
    [InlineData(null, AccountError.PasswordRequired)]
    [InlineData("Password@123", AccountError.PasswordTooCommon)]
    [InlineData("zq!wxrtk", AccountError.PasswordMissingUppercase)]
    public async Task Create_RefusedSecret_StoresNothing(string? candidate, AccountError expected)
    {
        await using var factory = new ApiFactory(database.ApplicationConnectionString);

        var result = await CreateAsync(factory, "refused@example.com", candidate);

        Assert.Equal([expected], result.Errors);
        Assert.Equal(0, await CountAsync("REFUSED@EXAMPLE.COM"));
    }

    [Fact]
    public async Task Create_AtTraceLevel_LogsNoSecretHashEmailOrConnectionString()
    {
        await using var factory = new ApiFactory(database.ApplicationConnectionString);

        var created = await CreateAsync(factory, "private.person@example.com", Secret);
        await CreateAsync(factory, "private.person@example.com", Secret);
        var account = await FindAsync(created.Account!.AccountId);
        var connection = new SqlConnectionStringBuilder(database.ApplicationConnectionString);
        string[] forbidden =
        [
            Secret,
            account.PasswordHash!,
            "private.person",
            database.ApplicationConnectionString,
            connection.Password,
            database.LoginName
        ];

        Assert.Contains(factory.Logs.Entries, entry => entry.Contains("INSERT", StringComparison.Ordinal));
        Assert.All(factory.Logs.Entries, entry => Assert.All(forbidden, value =>
            Assert.DoesNotContain(value, entry, StringComparison.OrdinalIgnoreCase)));
    }

    [Fact]
    public async Task Ready_WithTheRestrictedLogin_ReturnsHealthy()
    {
        await using var factory = new ApiFactory(database.ApplicationConnectionString);
        using var client = factory.CreateClient();

        using var response = await client.GetAsync("/health/ready", TestContext.Current.CancellationToken);

        Assert.True(response.IsSuccessStatusCode);
    }

    private static async Task<AccountCreationResult> CreateAsync(
        WebApplicationFactory<Program> factory,
        string? email,
        string? candidate)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var creator = scope.ServiceProvider.GetRequiredService<IAccountCreator>();

        return await creator.CreateAsync(email, candidate, TestContext.Current.CancellationToken);
    }

    private async Task<Account> FindAsync(Guid id)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.Users.AsNoTracking()
            .SingleAsync(account => account.Id == id, TestContext.Current.CancellationToken);
    }

    private async Task<int> CountAsync(string normalizedEmail)
    {
        await using var context = database.CreateAdministrativeContext();

        return await context.Users.CountAsync(
            account => account.NormalizedEmail == normalizedEmail,
            TestContext.Current.CancellationToken);
    }

    private sealed class Rendezvous(int participants) : IUserValidator<Account>
    {
        private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

        private readonly TaskCompletionSource _everyoneArrived = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _arrived;

        public async Task<IdentityResult> ValidateAsync(UserManager<Account> manager, Account user)
        {
            if (Interlocked.Increment(ref _arrived) == participants)
            {
                _everyoneArrived.SetResult();
            }

            await _everyoneArrived.Task.WaitAsync(Limit);
            return IdentityResult.Success;
        }
    }
}
