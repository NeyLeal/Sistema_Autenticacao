namespace Identity.Domain.Organizations;

public sealed class OrganizationMembership
{
    public OrganizationMembership(Guid accountId, Guid organizationId, DateTimeOffset createdAt)
    {
        AccountId = accountId;
        OrganizationId = organizationId;
        CreatedAt = createdAt;
    }

    public Guid AccountId { get; private set; }

    public Guid OrganizationId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }
}
