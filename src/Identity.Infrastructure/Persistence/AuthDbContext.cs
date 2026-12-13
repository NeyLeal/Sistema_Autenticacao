using Identity.Domain.Accounts;
using Identity.Domain.Oidc;
using Identity.Domain.Organizations;
using Identity.Domain.Recovery;
using Identity.Domain.Registrations;
using Identity.Domain.Security;
using Identity.Domain.Sessions;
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

    public DbSet<AccountSession> Sessions => Set<AccountSession>();

    public DbSet<PasswordResetToken> PasswordResetTokens => Set<PasswordResetToken>();

    public DbSet<OidcKey> OidcKeys => Set<OidcKey>();

    public DbSet<OidcKeyState> OidcKeyStates => Set<OidcKeyState>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.HasDefaultSchema(Schema);
        ConfigureAccounts(builder);
        ConfigureOrganizations(builder);
        ConfigurePendingRegistrations(builder);
        ConfigureSessions(builder);
        ConfigurePasswordResetTokens(builder);
        ConfigureOidcKeys(builder);
        builder.UseOpenIddict<Guid>();

        foreach (var foreignKey in builder.Model.GetEntityTypes().SelectMany(entity => entity.GetForeignKeys()))
        {
            foreignKey.DeleteBehavior = DeleteBehavior.Restrict;
        }
    }

    private static void ConfigureOidcKeys(ModelBuilder builder)
    {
        builder.Entity<OidcKey>(key =>
        {
            key.ToTable("OidcKeys", table => table.HasCheckConstraint(
                "CK_OidcKeys_Purpose",
                $"[Purpose] IN ({string.Join(", ", Enum.GetValues<OidcKeyPurpose>().Select(purpose => (int)purpose))})"));
            key.Property(entity => entity.Id).ValueGeneratedNever();
            key.Property(entity => entity.Purpose);
            key.Property(entity => entity.Generation);
            key.Property(entity => entity.CreatedAt);
            key.Property(entity => entity.ActivatesAt);
            key.Property(entity => entity.Emergency);
            key.Property(entity => entity.RevokedAt);
            key.Property(entity => entity.Nonce).HasMaxLength(12);
            key.Property(entity => entity.Ciphertext);
            key.Property(entity => entity.Tag).HasMaxLength(16);
            key.Ignore(entity => entity.HasMaterial);
            key.HasIndex(entity => new { entity.Purpose, entity.Generation }).IsUnique();
        });

        builder.Entity<OidcKeyState>(state =>
        {
            state.ToTable("OidcKeyState", table => table.HasCheckConstraint(
                "CK_OidcKeyState_Singleton",
                $"[Id] = {OidcKeyState.SingletonId}"));
            state.Property(entity => entity.Id).ValueGeneratedNever();
            state.Property(entity => entity.Generation);
        });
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

    private static void ConfigureSessions(ModelBuilder builder)
    {
        builder.Entity<AccountSession>(session =>
        {
            session.ToTable("Sessions");
            session.HasKey(entity => entity.TokenHash);
            session.Property(entity => entity.TokenHash).HasMaxLength(OpaqueToken.HashLength).IsFixedLength();
            session.Property(entity => entity.CreatedAt);
            session.Property(entity => entity.LastUsedAt);
            session.Property(entity => entity.ExpiresAt);
            session.HasOne<Account>().WithMany().HasForeignKey(entity => entity.AccountId);
            session.HasIndex(entity => entity.ExpiresAt);
            session.HasIndex(entity => entity.LastUsedAt);
        });
    }

    private static void ConfigurePasswordResetTokens(ModelBuilder builder)
    {
        builder.Entity<PasswordResetToken>(reset =>
        {
            reset.ToTable("PasswordResetTokens");
            reset.HasKey(entity => entity.AccountId);
            reset.Property(entity => entity.AccountId).ValueGeneratedNever();
            reset.Property(entity => entity.TokenHash).HasMaxLength(OpaqueToken.HashLength).IsFixedLength();
            reset.Property(entity => entity.CreatedAt);
            reset.Property(entity => entity.ExpiresAt);
            reset.HasOne<Account>().WithOne().HasForeignKey<PasswordResetToken>(entity => entity.AccountId);
            reset.HasIndex(entity => entity.TokenHash).IsUnique();
            reset.HasIndex(entity => entity.ExpiresAt);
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
            pending.Property(entity => entity.TokenHash).HasMaxLength(OpaqueToken.HashLength).IsFixedLength();
            pending.Property(entity => entity.CreatedAt);
            pending.Property(entity => entity.ExpiresAt);
            pending.Ignore(entity => entity.GrantsAdministration);
            pending.HasIndex(entity => entity.TokenHash).IsUnique();
            pending.HasIndex(entity => entity.ExpiresAt);
        });
    }
}
