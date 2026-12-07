using Identity.Domain.Accounts;
using Identity.Domain.Organizations;
using Identity.Domain.Registrations;
using Identity.Infrastructure.Accounts;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Identity.Infrastructure.Persistence;

public sealed class AuthDbContext(DbContextOptions<AuthDbContext> options)
    : IdentityUserContext<Account, Guid>(options)
{
    public const string Schema = "auth";
    public const string HistorySchema = "dbo";
    public const string HistoryTable = "__EFMigrationsHistory";

    private const int PasswordHashLength = 256;
    private const int ExternalKeyLength = 128;

    public DbSet<Organization> Organizations => Set<Organization>();

    public DbSet<OrganizationMembership> Memberships => Set<OrganizationMembership>();

    public DbSet<PendingRegistration> PendingRegistrations => Set<PendingRegistration>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.HasDefaultSchema(Schema);
        ConfigureAccounts(builder);
        ConfigureOrganizations(builder);
        ConfigurePendingRegistrations(builder);

        foreach (var foreignKey in builder.Model.GetEntityTypes().SelectMany(entity => entity.GetForeignKeys()))
        {
            foreignKey.DeleteBehavior = DeleteBehavior.Restrict;
        }
    }

    private static void ConfigureAccounts(ModelBuilder builder)
    {
        builder.Entity<Account>(account =>
        {
            account.ToTable("Accounts", table => table.HasCheckConstraint(
                "CK_Accounts_Status",
                $"[Status] IN ({string.Join(", ", Enum.GetValues<AccountStatus>().Select(status => (int)status))})"));
            account.Property(entity => entity.Id).ValueGeneratedNever();
            account.Property(entity => entity.UserName).IsRequired();
            account.Property(entity => entity.NormalizedUserName).IsRequired();
            account.Property(entity => entity.Email).IsRequired();
            account.Property(entity => entity.NormalizedEmail).IsRequired();
            account.Property(entity => entity.PasswordHash).HasMaxLength(PasswordHashLength);
            account.HasIndex(entity => entity.NormalizedEmail).HasDatabaseName("EmailIndex").IsUnique();
            account.HasIndex(entity => entity.NormalizedUserName).HasDatabaseName("UserNameIndex").IsUnique()
                .HasFilter(null);
            account.HasIndex(entity => entity.PersonId).IsUnique();
        });

        builder.Entity<IdentityUserClaim<Guid>>().ToTable("AccountClaims");
        builder.Entity<IdentityUserLogin<Guid>>(login =>
        {
            login.ToTable("AccountLogins");
            login.Property(entity => entity.LoginProvider).HasMaxLength(ExternalKeyLength);
            login.Property(entity => entity.ProviderKey).HasMaxLength(ExternalKeyLength);
        });
        builder.Entity<IdentityUserToken<Guid>>(token =>
        {
            token.ToTable("AccountTokens");
            token.Property(entity => entity.LoginProvider).HasMaxLength(ExternalKeyLength);
            token.Property(entity => entity.Name).HasMaxLength(ExternalKeyLength);
        });
    }

    private static void ConfigureOrganizations(ModelBuilder builder)
    {
        builder.Entity<Organization>(organization =>
        {
            organization.ToTable("Organizations");
            organization.Property(entity => entity.Id).ValueGeneratedNever();
            organization.Property(entity => entity.Name).HasMaxLength(Organization.MaximumNameLength).IsRequired();
            organization.Property(entity => entity.CreatedAt);
            organization.HasData(new Organization(
                Organization.DefaultId,
                Organization.DefaultName,
                Organization.DefaultCreatedAt));
        });

        builder.Entity<OrganizationMembership>(membership =>
        {
            membership.ToTable("OrganizationMemberships");
            membership.HasKey(entity => new { entity.AccountId, entity.OrganizationId });
            membership.Property(entity => entity.CreatedAt);
            membership.Property(entity => entity.IsAdministrator);
            membership.HasOne<Account>().WithMany().HasForeignKey(entity => entity.AccountId);
            membership.HasOne<Organization>().WithMany().HasForeignKey(entity => entity.OrganizationId);
        });
    }

    private static void ConfigurePendingRegistrations(ModelBuilder builder)
    {
        builder.Entity<PendingRegistration>(pending =>
        {
            pending.ToTable("PendingRegistrations", table => table.HasCheckConstraint(
                "CK_PendingRegistrations_Kind",
                $"[Kind] IN ({string.Join(", ", Enum.GetValues<PendingRegistrationKind>().Select(kind => (int)kind))})"));
            pending.HasKey(entity => entity.NormalizedEmail);
            pending.Property(entity => entity.NormalizedEmail).HasMaxLength(EmailAddress.MaximumLength);
            pending.Property(entity => entity.Email).HasMaxLength(EmailAddress.MaximumLength).IsRequired();
            pending.Property(entity => entity.Kind);
            pending.Property(entity => entity.TokenHash).HasMaxLength(ConfirmationToken.HashLength).IsFixedLength();
            pending.Property(entity => entity.CreatedAt);
            pending.Property(entity => entity.ExpiresAt);
            pending.Ignore(entity => entity.GrantsAdministration);
            pending.HasIndex(entity => entity.TokenHash).IsUnique();
            pending.HasIndex(entity => entity.ExpiresAt);
        });
    }
}
