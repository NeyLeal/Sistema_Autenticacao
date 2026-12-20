using Identity.Domain.AccessControl;
using Identity.Domain.Accounts;
using Identity.Domain.Mfa;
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
using OpenIddict.EntityFrameworkCore.Models;

namespace Identity.Infrastructure.Persistence;

public sealed class AuthDbContext(DbContextOptions<AuthDbContext> options)
    : IdentityUserContext<Account, Guid>(options)
{
    public const string Schema = "auth";
    public const string AuditSchema = "audit";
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

    public DbSet<PermissionDefinition> ApplicationPermissions => Set<PermissionDefinition>();

    public DbSet<ApplicationRole> ApplicationRoles => Set<ApplicationRole>();

    public DbSet<RolePermissionLink> ApplicationRolePermissions => Set<RolePermissionLink>();

    public DbSet<ApplicationRoleAssignment> ApplicationRoleAssignments => Set<ApplicationRoleAssignment>();

    public DbSet<AccessAuditEvent> AccessAuditEvents => Set<AccessAuditEvent>();

    public DbSet<TotpFactor> TotpFactors => Set<TotpFactor>();

    public DbSet<AccountRecoveryCode> RecoveryCodes => Set<AccountRecoveryCode>();

    public DbSet<MfaChallenge> MfaChallenges => Set<MfaChallenge>();

    public DbSet<MfaRecovery> MfaRecoveries => Set<MfaRecovery>();

    public DbSet<MfaAuditEvent> MfaAuditEvents => Set<MfaAuditEvent>();

    public DbSet<IdentityUserPasskey<Guid>> Passkeys => Set<IdentityUserPasskey<Guid>>();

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
        ConfigureAccessControl(builder);
        ConfigureSecondFactors(builder);

        foreach (var foreignKey in builder.Model.GetEntityTypes().SelectMany(entity => entity.GetForeignKeys()))
        {
            foreignKey.DeleteBehavior = DeleteBehavior.Restrict;
        }
    }

    private static void ConfigureAccessControl(ModelBuilder builder)
    {
        builder.Entity<PermissionDefinition>(permission =>
        {
            permission.ToTable("ApplicationPermissions");
            permission.Property(entity => entity.Id).ValueGeneratedNever();
            permission.Property(entity => entity.Name)
                .HasMaxLength(AccessName.MaximumLength)
                .IsUnicode(false)
                .IsRequired();
            permission.Property(entity => entity.CreatedAt);
            permission.HasAlternateKey(entity => new { entity.Id, entity.ApplicationId });
            permission.HasIndex(entity => new { entity.ApplicationId, entity.Name }).IsUnique();
            permission.HasOne<OpenIddictEntityFrameworkCoreApplication<Guid>>()
                .WithMany()
                .HasForeignKey(entity => entity.ApplicationId);
        });

        builder.Entity<ApplicationRole>(role =>
        {
            role.ToTable("ApplicationRoles");
            role.Property(entity => entity.Id).ValueGeneratedNever();
            role.Property(entity => entity.Name)
                .HasMaxLength(AccessName.MaximumLength)
                .IsUnicode(false)
                .IsRequired();
            role.Property(entity => entity.CreatedAt);
            role.HasAlternateKey(entity => new { entity.Id, entity.ApplicationId });
            role.HasIndex(entity => new { entity.ApplicationId, entity.Name }).IsUnique();
            role.HasOne<OpenIddictEntityFrameworkCoreApplication<Guid>>()
                .WithMany()
                .HasForeignKey(entity => entity.ApplicationId);
        });

        builder.Entity<RolePermissionLink>(link =>
        {
            link.ToTable("ApplicationRolePermissions");
            link.HasKey(entity => new { entity.RoleId, entity.PermissionId });
            link.HasOne<ApplicationRole>()
                .WithMany()
                .HasForeignKey(entity => new { entity.RoleId, entity.ApplicationId })
                .HasPrincipalKey(entity => new { entity.Id, entity.ApplicationId });
            link.HasOne<PermissionDefinition>()
                .WithMany()
                .HasForeignKey(entity => new { entity.PermissionId, entity.ApplicationId })
                .HasPrincipalKey(entity => new { entity.Id, entity.ApplicationId });
        });

        builder.Entity<ApplicationRoleAssignment>(assignment =>
        {
            assignment.ToTable("ApplicationRoleAssignments");
            assignment.HasKey(entity => new { entity.AccountId, entity.OrganizationId, entity.RoleId });
            assignment.Property(entity => entity.CreatedAt);
            assignment.HasOne<OrganizationMembership>()
                .WithMany()
                .HasForeignKey(entity => new { entity.AccountId, entity.OrganizationId });
            assignment.HasOne<ApplicationRole>().WithMany().HasForeignKey(entity => entity.RoleId);
        });

        builder.Entity<AccessAuditEvent>(audit =>
        {
            var actions = string.Join(", ", Enum.GetValues<AccessAuditAction>().Select(action => (int)action));
            var results = string.Join(", ", Enum.GetValues<AccessAuditResult>().Select(result => (int)result));
            audit.ToTable("AccessAuditEvents", AuditSchema, table =>
            {
                table.HasCheckConstraint("CK_AccessAuditEvents_Action", $"[Action] IN ({actions})");
                table.HasCheckConstraint("CK_AccessAuditEvents_Result", $"[Result] IN ({results})");
            });
            audit.Property(entity => entity.Id).ValueGeneratedNever();
            audit.Property(entity => entity.OccurredAt);
            audit.Property(entity => entity.Action);
            audit.Property(entity => entity.Result);
            audit.Property(entity => entity.CorrelationId);
            audit.Property(entity => entity.ApplicationId);
            audit.Property(entity => entity.RoleId);
            audit.Property(entity => entity.PermissionId);
            audit.Property(entity => entity.OrganizationId);
            audit.HasIndex(entity => entity.OccurredAt);
        });
    }

    private static void ConfigureSecondFactors(ModelBuilder builder)
    {
        builder.Entity<TotpFactor>(factor =>
        {
            factor.ToTable("AccountTotpFactors");
            factor.HasKey(entity => entity.AccountId);
            factor.Property(entity => entity.AccountId).ValueGeneratedNever();
            factor.Property(entity => entity.Nonce).HasMaxLength(12);
            factor.Property(entity => entity.Ciphertext).HasMaxLength(64);
            factor.Property(entity => entity.Tag).HasMaxLength(16);
            factor.Property(entity => entity.Binding).HasMaxLength(OpaqueToken.HashLength);
            factor.Property(entity => entity.OpeningHash).HasMaxLength(OpaqueToken.HashLength);
            factor.Property(entity => entity.CreatedAt);
            factor.Property(entity => entity.CorrelationId);
            factor.Property(entity => entity.RecoveryId);
            factor.Property(entity => entity.ConfirmedAt);
            factor.Property(entity => entity.LastAcceptedStep);
            factor.HasOne<Account>().WithOne().HasForeignKey<TotpFactor>(entity => entity.AccountId);
        });

        builder.Entity<AccountRecoveryCode>(code =>
        {
            code.ToTable("AccountRecoveryCodes");
            code.HasKey(entity => new { entity.AccountId, entity.CodeHash });
            code.Property(entity => entity.CodeHash).HasMaxLength(OpaqueToken.HashLength).IsFixedLength();
            code.HasOne<Account>().WithMany().HasForeignKey(entity => entity.AccountId);
        });

        builder.Entity<MfaChallenge>(challenge =>
        {
            challenge.ToTable("MfaChallenges");
            challenge.HasKey(entity => entity.TokenHash);
            challenge.Property(entity => entity.TokenHash).HasMaxLength(OpaqueToken.HashLength).IsFixedLength();
            challenge.Property(entity => entity.Purpose);
            challenge.Property(entity => entity.Operation);
            challenge.Property(entity => entity.SecurityStamp).HasMaxLength(256).IsRequired();
            challenge.Property(entity => entity.Binding).HasMaxLength(OpaqueToken.HashLength);
            challenge.Property(entity => entity.State);
            challenge.Property(entity => entity.CorrelationId);
            challenge.Property(entity => entity.RecoveryId);
            challenge.Property(entity => entity.CreatedAt);
            challenge.Property(entity => entity.ExpiresAt);
            challenge.Ignore(entity => entity.IsPending);
            challenge.HasOne<Account>().WithMany().HasForeignKey(entity => entity.AccountId);
            challenge.HasIndex(entity => entity.ExpiresAt);
        });

        builder.Entity<MfaRecovery>(recovery =>
        {
            recovery.ToTable("MfaRecoveries");
            recovery.HasKey(entity => entity.AccountId);
            recovery.Property(entity => entity.AccountId).ValueGeneratedNever();
            recovery.Property(entity => entity.TokenHash).HasMaxLength(OpaqueToken.HashLength).IsFixedLength();
            recovery.Property(entity => entity.IssuedAt);
            recovery.Property(entity => entity.ExpiresAt);
            recovery.Property(entity => entity.ConsumedAt);
            recovery.Property(entity => entity.CorrelationId);
            recovery.HasOne<Account>().WithOne().HasForeignKey<MfaRecovery>(entity => entity.AccountId);
        });

        builder.Entity<MfaAuditEvent>(audit =>
        {
            var actions = string.Join(", ", Enum.GetValues<MfaAuditAction>().Select(action => (int)action));
            var results = string.Join(", ", Enum.GetValues<MfaAuditResult>().Select(result => (int)result));
            audit.ToTable("MfaAuditEvents", AuditSchema, table =>
            {
                table.HasCheckConstraint("CK_MfaAuditEvents_Action", $"[Action] IN ({actions})");
                table.HasCheckConstraint("CK_MfaAuditEvents_Result", $"[Result] IN ({results})");
            });
            audit.Property(entity => entity.Id).ValueGeneratedNever();
            audit.Property(entity => entity.OccurredAt);
            audit.Property(entity => entity.Action);
            audit.Property(entity => entity.Result);
            audit.Property(entity => entity.CorrelationId);
            audit.Property(entity => entity.RecoveryId);
            audit.HasIndex(entity => entity.OccurredAt);
            audit.HasIndex(entity => entity.CorrelationId);
        });

        builder.Entity<IdentityUserPasskey<Guid>>(passkey =>
        {
            passkey.ToTable("AccountPasskeys");
            passkey.HasKey(entity => entity.CredentialId).IsClustered(false);
            passkey.Property(entity => entity.CredentialId).HasMaxLength(1023);
            passkey.OwnsOne(entity => entity.Data).ToJson();
            passkey.HasOne<Account>().WithMany().HasForeignKey(entity => entity.UserId);
            passkey.HasIndex(entity => entity.UserId);
        });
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
            session.Property(entity => entity.Methods).HasDefaultValue(AuthenticationMethods.PasswordProof);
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
