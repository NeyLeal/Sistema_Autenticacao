namespace Identity.Domain.AccessControl;

public sealed class ApplicationRoleAssignment
{
    public ApplicationRoleAssignment(Guid accountId, Guid organizationId, Guid roleId, DateTimeOffset createdAt)
    {
        AccountId = accountId;
        OrganizationId = organizationId;
        RoleId = roleId;
        CreatedAt = createdAt;
    }

    public Guid AccountId { get; private set; }

    public Guid OrganizationId { get; private set; }

    public Guid RoleId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }
}
