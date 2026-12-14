namespace Identity.Domain.AccessControl;

public sealed class PermissionDefinition
{
    public PermissionDefinition(Guid id, Guid applicationId, string name, DateTimeOffset createdAt)
    {
        Id = id;
        ApplicationId = applicationId;
        Name = name;
        CreatedAt = createdAt;
    }

    public Guid Id { get; private set; }

    public Guid ApplicationId { get; private set; }

    public string Name { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }
}
