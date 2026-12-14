using System.Linq.Expressions;
using System.Text.Json;
using Identity.Application.AccessControl;
using Identity.Application.Oidc;
using Identity.Domain.AccessControl;
using Identity.Domain.Accounts;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Identity;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.EntityFrameworkCore.Models;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Identity.Infrastructure.AccessControl;

internal sealed class AccessStore(
    AuthDbContext database,
    IOpenIddictApplicationManager applications,
    ILookupNormalizer normalizer) : IAccessStore
{
    private const int DuplicateKeyInUniqueIndex = 2601;
    private const int DuplicateKeyInConstraint = 2627;
    private const int ForeignKeyConflict = 547;

    public async Task<Guid?> FindResourceAsync(string clientId, CancellationToken cancellationToken)
    {
        var application = await applications.FindByClientIdAsync(clientId, cancellationToken);

        if (application is null
            || !await applications.HasClientTypeAsync(application, ClientTypes.Confidential, cancellationToken))
        {
            return null;
        }

        var properties = await applications.GetPropertiesAsync(application, cancellationToken);

        return properties.TryGetValue(ClientProperties.Resource, out var value) && value.ValueKind == JsonValueKind.True
            ? Guid.Parse((await applications.GetIdAsync(application, cancellationToken))!)
            : null;
    }

    public Task<AccessStatus> CreatePermissionAsync(
        Guid applicationId,
        string permission,
        AccessOperation operation,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            async () =>
            {
                if (await PermissionIdAsync(applicationId, permission, cancellationToken) is not null)
                {
                    return AccessStatus.Unchanged;
                }

                var created = new PermissionDefinition(
                    Guid.CreateVersion7(operation.OccurredAt), applicationId, permission, operation.OccurredAt);
                database.ApplicationPermissions.Add(created);
                Audit(operation, AccessAuditAction.PermissionCreated, applicationId, permissionId: created.Id);

                return AccessStatus.Applied;
            },
            cancellationToken);

    public Task<AccessStatus> CreateRoleAsync(
        Guid applicationId,
        string role,
        AccessOperation operation,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            async () =>
            {
                if (await RoleIdAsync(applicationId, role, cancellationToken) is not null)
                {
                    return AccessStatus.Unchanged;
                }

                var created = new ApplicationRole(
                    Guid.CreateVersion7(operation.OccurredAt), applicationId, role, operation.OccurredAt);
                database.ApplicationRoles.Add(created);
                Audit(operation, AccessAuditAction.RoleCreated, applicationId, roleId: created.Id);

                return AccessStatus.Applied;
            },
            cancellationToken);

    public Task<AccessStatus> IncludePermissionAsync(
        Guid applicationId,
        string role,
        string permission,
        AccessOperation operation,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            async () =>
            {
                if (await RoleIdAsync(applicationId, role, cancellationToken) is not { } roleId)
                {
                    return AccessStatus.UnknownRole;
                }

                if (await PermissionIdAsync(applicationId, permission, cancellationToken) is not { } permissionId)
                {
                    return AccessStatus.UnknownPermission;
                }

                if (await database.ApplicationRolePermissions.AnyAsync(
                        link => link.RoleId == roleId && link.PermissionId == permissionId,
                        cancellationToken))
                {
                    return AccessStatus.Unchanged;
                }

                database.ApplicationRolePermissions.Add(
                    new RolePermissionLink(roleId, permissionId, applicationId));
                Audit(operation, AccessAuditAction.PermissionIncluded, applicationId, roleId, permissionId);

                return AccessStatus.Applied;
            },
            cancellationToken);

    public Task<AccessStatus> ExcludePermissionAsync(
        Guid applicationId,
        string role,
        string permission,
        AccessOperation operation,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            async () =>
            {
                if (await RoleIdAsync(applicationId, role, cancellationToken) is not { } roleId)
                {
                    return AccessStatus.UnknownRole;
                }

                if (await PermissionIdAsync(applicationId, permission, cancellationToken) is not { } permissionId)
                {
                    return AccessStatus.UnknownPermission;
                }

                var removed = await database.ApplicationRolePermissions
                    .Where(link => link.RoleId == roleId && link.PermissionId == permissionId)
                    .ExecuteDeleteAsync(cancellationToken);

                if (removed == 0)
                {
                    return AccessStatus.Unchanged;
                }

                Audit(operation, AccessAuditAction.PermissionExcluded, applicationId, roleId, permissionId);

                return AccessStatus.Applied;
            },
            cancellationToken);

    public async Task<AccessMemberLookup> FindMemberAsync(
        string email,
        Guid? organizationId,
        CancellationToken cancellationToken)
    {
        var normalized = normalizer.NormalizeEmail(email);
        var accountId = await database.Users
            .Where(account => account.NormalizedEmail == normalized)
            .Select(account => (Guid?)account.Id)
            .SingleOrDefaultAsync(cancellationToken);

        if (accountId is null)
        {
            return new AccessMemberLookup(AccessStatus.UnknownAccount, null);
        }

        var organizations = await database.Memberships
            .Where(membership => membership.AccountId == accountId
                && (organizationId == null || membership.OrganizationId == organizationId))
            .Select(membership => membership.OrganizationId)
            .Take(2)
            .ToListAsync(cancellationToken);

        return organizations.Count switch
        {
            0 => new AccessMemberLookup(AccessStatus.NotMember, null),
            1 => new AccessMemberLookup(AccessStatus.Unchanged, new AccessMember(accountId.Value, organizations[0])),
            _ => new AccessMemberLookup(AccessStatus.AmbiguousOrganization, null)
        };
    }

    public Task<AccessStatus> AssignRoleAsync(
        Guid applicationId,
        string role,
        AccessMember member,
        AccessOperation operation,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            async () =>
            {
                if (await RoleIdAsync(applicationId, role, cancellationToken) is not { } roleId)
                {
                    return AccessStatus.UnknownRole;
                }

                if (await database.ApplicationRoleAssignments.AnyAsync(Assignment(member, roleId), cancellationToken))
                {
                    return AccessStatus.Unchanged;
                }

                database.ApplicationRoleAssignments.Add(new ApplicationRoleAssignment(
                    member.AccountId, member.OrganizationId, roleId, operation.OccurredAt));
                Audit(
                    operation,
                    AccessAuditAction.RoleAssigned,
                    applicationId,
                    roleId,
                    organizationId: member.OrganizationId);

                return AccessStatus.Applied;
            },
            cancellationToken);

    public Task<AccessStatus> RemoveRoleAsync(
        Guid applicationId,
        string role,
        AccessMember member,
        AccessOperation operation,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            async () =>
            {
                if (await RoleIdAsync(applicationId, role, cancellationToken) is not { } roleId)
                {
                    return AccessStatus.UnknownRole;
                }

                var removed = await database.ApplicationRoleAssignments
                    .Where(Assignment(member, roleId))
                    .ExecuteDeleteAsync(cancellationToken);

                if (removed == 0)
                {
                    return AccessStatus.Unchanged;
                }

                Audit(
                    operation,
                    AccessAuditAction.RoleRemoved,
                    applicationId,
                    roleId,
                    organizationId: member.OrganizationId);

                return AccessStatus.Applied;
            },
            cancellationToken);

    public async Task<AccessCatalog> ListAsync(
        Guid applicationId,
        AccessMember? member,
        CancellationToken cancellationToken)
    {
        var roles = database.ApplicationRoles.Where(role => role.ApplicationId == applicationId);

        if (member is not null)
        {
            roles = roles.Where(role => database.ApplicationRoleAssignments.Any(assignment =>
                assignment.RoleId == role.Id
                && assignment.AccountId == member.AccountId
                && assignment.OrganizationId == member.OrganizationId));
        }

        var described = await roles
            .Select(role => new
            {
                role.Name,
                Permissions = (
                    from link in database.ApplicationRolePermissions
                    where link.RoleId == role.Id
                    join permission in database.ApplicationPermissions on link.PermissionId equals permission.Id
                    select permission.Name).ToList()
            })
            .AsNoTracking()
            .ToListAsync(cancellationToken);
        var permissions = member is null
            ? await database.ApplicationPermissions
                .Where(permission => permission.ApplicationId == applicationId)
                .Select(permission => permission.Name)
                .ToListAsync(cancellationToken)
            : [.. described.SelectMany(role => role.Permissions)];

        return new AccessCatalog(
            Ordered(permissions),
            [.. described
                .OrderBy(role => role.Name, StringComparer.Ordinal)
                .Select(role => new AccessRoleDescription(role.Name, Ordered(role.Permissions)))]);
    }

    public Task<AccessStatus> SetRolesScopeAsync(
        string clientId,
        bool allowed,
        AccessOperation operation,
        CancellationToken cancellationToken) =>
        ChangeAsync(
            async () =>
            {
                var application = await applications.FindByClientIdAsync(clientId, cancellationToken);

                if (application is null)
                {
                    return AccessStatus.UnknownClient;
                }

                var descriptor = new OpenIddictApplicationDescriptor();
                await applications.PopulateAsync(descriptor, application, cancellationToken);

                if (!descriptor.Permissions.Contains(Permissions.GrantTypes.AuthorizationCode))
                {
                    return AccessStatus.NotInteractive;
                }

                var changed = allowed
                    ? descriptor.Permissions.Add(Permissions.Scopes.Roles)
                    : descriptor.Permissions.Remove(Permissions.Scopes.Roles);

                if (!changed)
                {
                    return AccessStatus.Unchanged;
                }

                await applications.UpdateAsync(application, descriptor, cancellationToken);
                Audit(
                    operation,
                    allowed ? AccessAuditAction.RolesScopeAllowed : AccessAuditAction.RolesScopeWithdrawn,
                    Guid.Parse((await applications.GetIdAsync(application, cancellationToken))!));

                return AccessStatus.Applied;
            },
            cancellationToken);

    public async Task<AccessGrants> FindGrantsAsync(
        Guid applicationId,
        Guid personId,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var found = await (
            from account in Eligible(personId, now)
            from assignment in database.ApplicationRoleAssignments
            where assignment.AccountId == account.Id
                && database.Memberships.Count(membership => membership.AccountId == account.Id) == 1
            join role in database.ApplicationRoles on assignment.RoleId equals role.Id
            where role.ApplicationId == applicationId
            select new
            {
                role.Name,
                Permissions = (
                    from link in database.ApplicationRolePermissions
                    where link.RoleId == role.Id
                    join permission in database.ApplicationPermissions on link.PermissionId equals permission.Id
                    select permission.Name).ToList()
            })
            .AsNoTracking()
            .ToListAsync(cancellationToken);

        return new AccessGrants(
            Ordered(found.Select(role => role.Name)),
            Ordered(found.SelectMany(role => role.Permissions)));
    }

    public Task<bool> IsPermittedAsync(
        Guid applicationId,
        string subject,
        Guid personId,
        string permission,
        Guid? organizationId,
        DateTimeOffset now,
        CancellationToken cancellationToken) =>
        (
            from account in Eligible(personId, now)
            from assignment in database.ApplicationRoleAssignments
            where assignment.AccountId == account.Id
                && !database.Set<OpenIddictEntityFrameworkCoreApplication<Guid>>()
                    .Any(client => client.ClientId == subject)
                && (organizationId == null
                    ? database.Memberships.Count(membership => membership.AccountId == account.Id) == 1
                    : assignment.OrganizationId == organizationId)
            join role in database.ApplicationRoles on assignment.RoleId equals role.Id
            where role.ApplicationId == applicationId
            join link in database.ApplicationRolePermissions on role.Id equals link.RoleId
            join granted in database.ApplicationPermissions on link.PermissionId equals granted.Id
            where granted.ApplicationId == applicationId && granted.Name == permission
            select granted.Id)
        .AnyAsync(cancellationToken);

    public Task DeleteExpiredAuditAsync(CancellationToken cancellationToken) =>
        database.Database.ExecuteSqlRawAsync("EXEC audit.DeleteExpiredAccessAuditEvents", cancellationToken);

    private IQueryable<Account> Eligible(Guid personId, DateTimeOffset now) =>
        database.Users.Where(account => account.PersonId == personId
            && account.Status == AccountStatus.Active
            && account.EmailConfirmed
            && (account.LockoutEnd == null || account.LockoutEnd <= now));

    private Task<Guid?> RoleIdAsync(Guid applicationId, string name, CancellationToken cancellationToken) =>
        database.ApplicationRoles
            .Where(role => role.ApplicationId == applicationId && role.Name == name)
            .Select(role => (Guid?)role.Id)
            .SingleOrDefaultAsync(cancellationToken);

    private Task<Guid?> PermissionIdAsync(Guid applicationId, string name, CancellationToken cancellationToken) =>
        database.ApplicationPermissions
            .Where(permission => permission.ApplicationId == applicationId && permission.Name == name)
            .Select(permission => (Guid?)permission.Id)
            .SingleOrDefaultAsync(cancellationToken);

    private static Expression<Func<ApplicationRoleAssignment, bool>> Assignment(AccessMember member, Guid roleId) =>
        assignment => assignment.AccountId == member.AccountId
            && assignment.OrganizationId == member.OrganizationId
            && assignment.RoleId == roleId;

    private void Audit(
        AccessOperation operation,
        AccessAuditAction action,
        Guid applicationId,
        Guid? roleId = null,
        Guid? permissionId = null,
        Guid? organizationId = null) =>
        database.AccessAuditEvents.Add(new AccessAuditEvent(
            Guid.CreateVersion7(operation.OccurredAt),
            operation.OccurredAt,
            action,
            AccessAuditResult.Applied,
            operation.CorrelationId,
            applicationId,
            roleId,
            permissionId,
            organizationId));

    private async Task<AccessStatus> ChangeAsync(
        Func<Task<AccessStatus>> change,
        CancellationToken cancellationToken)
    {
        try
        {
            return await database.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
            {
                database.ChangeTracker.Clear();
                await using var transaction = await database.Database.BeginTransactionAsync(cancellationToken);
                var status = await change();

                if (status == AccessStatus.Applied)
                {
                    await database.SaveChangesAsync(cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                }

                return status;
            });
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqlException
        {
            Number: DuplicateKeyInUniqueIndex or DuplicateKeyInConstraint
        })
        {
            database.ChangeTracker.Clear();
            return AccessStatus.Unchanged;
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqlException { Number: ForeignKeyConflict })
        {
            database.ChangeTracker.Clear();
            return AccessStatus.Conflict;
        }
        catch (OpenIddictExceptions.ConcurrencyException)
        {
            database.ChangeTracker.Clear();
            return AccessStatus.Conflict;
        }
    }

    private static string[] Ordered(IEnumerable<string> names) =>
        [.. names.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
}
