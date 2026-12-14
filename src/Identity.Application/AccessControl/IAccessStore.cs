namespace Identity.Application.AccessControl;

public enum AccessStatus
{
    Applied,
    Unchanged,
    InvalidName,
    InvalidEmail,
    UnknownResource,
    UnknownClient,
    NotInteractive,
    UnknownRole,
    UnknownPermission,
    UnknownAccount,
    NotMember,
    AmbiguousOrganization,
    Conflict
}

public sealed record AccessOperation(Guid CorrelationId, DateTimeOffset OccurredAt);

public sealed record AccessMember(Guid AccountId, Guid OrganizationId)
{
    public override string ToString() => nameof(AccessMember);
}

public sealed record AccessMemberLookup(AccessStatus Status, AccessMember? Member);

public sealed record AccessRoleDescription(string Name, IReadOnlyList<string> Permissions);

public sealed record AccessCatalog(IReadOnlyList<string> Permissions, IReadOnlyList<AccessRoleDescription> Roles);

public sealed record AccessGrants(IReadOnlyList<string> Roles, IReadOnlyList<string> Permissions);

public interface IAccessStore
{
    Task<Guid?> FindResourceAsync(string clientId, CancellationToken cancellationToken);

    Task<AccessStatus> CreatePermissionAsync(
        Guid applicationId,
        string permission,
        AccessOperation operation,
        CancellationToken cancellationToken);

    Task<AccessStatus> CreateRoleAsync(
        Guid applicationId,
        string role,
        AccessOperation operation,
        CancellationToken cancellationToken);

    Task<AccessStatus> IncludePermissionAsync(
        Guid applicationId,
        string role,
        string permission,
        AccessOperation operation,
        CancellationToken cancellationToken);

    Task<AccessStatus> ExcludePermissionAsync(
        Guid applicationId,
        string role,
        string permission,
        AccessOperation operation,
        CancellationToken cancellationToken);

    Task<AccessMemberLookup> FindMemberAsync(string email, Guid? organizationId, CancellationToken cancellationToken);

    Task<AccessStatus> AssignRoleAsync(
        Guid applicationId,
        string role,
        AccessMember member,
        AccessOperation operation,
        CancellationToken cancellationToken);

    Task<AccessStatus> RemoveRoleAsync(
        Guid applicationId,
        string role,
        AccessMember member,
        AccessOperation operation,
        CancellationToken cancellationToken);

    Task<AccessCatalog> ListAsync(Guid applicationId, AccessMember? member, CancellationToken cancellationToken);

    Task<AccessStatus> SetRolesScopeAsync(
        string clientId,
        bool allowed,
        AccessOperation operation,
        CancellationToken cancellationToken);

    Task<AccessGrants> FindGrantsAsync(
        Guid applicationId,
        Guid personId,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task<bool> IsPermittedAsync(
        Guid applicationId,
        string subject,
        Guid personId,
        string permission,
        Guid? organizationId,
        DateTimeOffset now,
        CancellationToken cancellationToken);

    Task DeleteExpiredAuditAsync(CancellationToken cancellationToken);
}
