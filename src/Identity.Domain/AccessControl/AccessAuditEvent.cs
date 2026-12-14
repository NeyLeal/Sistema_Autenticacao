namespace Identity.Domain.AccessControl;

public enum AccessAuditAction
{
    PermissionCreated = 0,
    RoleCreated = 1,
    PermissionIncluded = 2,
    PermissionExcluded = 3,
    RoleAssigned = 4,
    RoleRemoved = 5,
    RolesScopeAllowed = 6,
    RolesScopeWithdrawn = 7
}

public enum AccessAuditResult
{
    Applied = 0
}

public sealed class AccessAuditEvent
{
    public static readonly TimeSpan Retention = TimeSpan.FromDays(365);

    public AccessAuditEvent(
        Guid id,
        DateTimeOffset occurredAt,
        AccessAuditAction action,
        AccessAuditResult result,
        Guid correlationId,
        Guid applicationId,
        Guid? roleId = null,
        Guid? permissionId = null,
        Guid? organizationId = null)
    {
        Id = id;
        OccurredAt = occurredAt;
        Action = action;
        Result = result;
        CorrelationId = correlationId;
        ApplicationId = applicationId;
        RoleId = roleId;
        PermissionId = permissionId;
        OrganizationId = organizationId;
    }

    public Guid Id { get; private set; }

    public DateTimeOffset OccurredAt { get; private set; }

    public AccessAuditAction Action { get; private set; }

    public AccessAuditResult Result { get; private set; }

    public Guid CorrelationId { get; private set; }

    public Guid ApplicationId { get; private set; }

    public Guid? RoleId { get; private set; }

    public Guid? PermissionId { get; private set; }

    public Guid? OrganizationId { get; private set; }
}
