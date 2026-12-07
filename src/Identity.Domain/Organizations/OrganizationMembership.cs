namespace Identity.Domain.Organizations;

public sealed class OrganizationMembership
{
    public OrganizationMembership(
        Guid accountId,
        Guid organizationId,
        DateTimeOffset createdAt,
        bool isAdministrator = false)
    {
        AccountId = accountId;
        OrganizationId = organizationId;
        CreatedAt = createdAt;
        IsAdministrator = isAdministrator;
    }

    public Guid AccountId { get; private set; }

    public Guid OrganizationId { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public bool IsAdministrator { get; private set; }
}
