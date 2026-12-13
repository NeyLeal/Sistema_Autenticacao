using Identity.Domain.Accounts;
using Identity.Infrastructure;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Passwords;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Identity.UnitTests;

public sealed class AccountModelTests
{
    [Fact]
    public void CreatePending_StartsUnconfirmedWithServerGeneratedIdentifiers()
    {
        var account = Account.CreatePending("owner@example.com", DateTimeOffset.UtcNow);

        Assert.Equal(AccountStatus.Pending, account.Status);
        Assert.False(account.EmailConfirmed);
        Assert.True(account.LockoutEnabled);
        Assert.Equal(7, account.Id.Version);
        Assert.Equal(7, account.PersonId.Version);
        Assert.NotEqual(account.Id, account.PersonId);
    }

    [Fact]
    public void AccountStatus_HasOnlyTheThreeStates() =>
        Assert.Equal(["Pending", "Active", "Disabled"], Enum.GetNames<AccountStatus>());

    [Fact]
    public void EmailAddress_TrimsAndComposes()
    {
        Assert.True(EmailAddress.TryNormalize("  Jose\u0301@Example.com ", out var email));
        Assert.Equal("Jos\u00e9@Example.com", email);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("   ")]
    [InlineData("a\u0000b@example.com")]
    [InlineData("a\u200bb@example.com")]
    public void EmailAddress_RefusesEmptyOrInvisibleCharacters(string? input) =>
        Assert.False(EmailAddress.TryNormalize(input, out _));

    [Theory]
    [InlineData(254, true)]
    [InlineData(255, false)]
    public void EmailAddress_LimitsTheLength(int length, bool accepted) =>
        Assert.Equal(accepted, EmailAddress.TryNormalize(new string('a', length - 6) + "@x.com", out _));

    [Fact]
    public void Container_RegistersOnlyTheArgon2idHasherAndTheProjectValidator()
    {
        var services = new ServiceCollection().AddLogging().AddAccounts();

        var hasher = Assert.Single(services, service => service.ServiceType == typeof(IPasswordHasher<Account>));
        var validator = Assert.Single(services, service => service.ServiceType == typeof(IPasswordValidator<Account>));

        Assert.Equal(typeof(Argon2idPasswordHasher), hasher.ImplementationType);
        Assert.Equal(typeof(AccountPasswordValidator), validator.ImplementationType);
        Assert.DoesNotContain(services, service =>
            service.ServiceType.GenericTypeArguments.Contains(typeof(PasswordHasherOptions)));
    }

    [Fact]
    public void Model_NeverCascadesDeletes()
    {
        using var context = new AuthDbContextDesignFactory().CreateDbContext([]);

        var foreignKeys = context.Model.GetEntityTypes().SelectMany(entity => entity.GetForeignKeys()).ToList();

        Assert.Equal(10, foreignKeys.Count);
        Assert.All(foreignKeys, key => Assert.Equal(DeleteBehavior.Restrict, key.DeleteBehavior));
    }
}
