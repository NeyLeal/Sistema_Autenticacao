namespace Identity.Domain.AccessControl;

public sealed class RolePermissionLink
{
    public RolePermissionLink(Guid roleId, Guid permissionId, Guid applicationId)
    {
        RoleId = roleId;
        PermissionId = permissionId;
        ApplicationId = applicationId;
    }

    public Guid RoleId { get; private set; }

    public Guid PermissionId { get; private set; }

    public Guid ApplicationId { get; private set; }
}
