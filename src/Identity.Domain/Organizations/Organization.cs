namespace Identity.Domain.Organizations;

public sealed class Organization
{
    public const int MaximumNameLength = 200;
    public const string DefaultName = "Organização padrão";

    public static readonly Guid DefaultId = new("019375a0-0000-7000-8000-000000000001");

    public static readonly DateTimeOffset DefaultCreatedAt = new(2026, 12, 7, 0, 0, 0, TimeSpan.Zero);

    public Organization(Guid id, string name, DateTimeOffset createdAt)
    {
        Id = id;
        Name = name;
        CreatedAt = createdAt;
    }

    public Guid Id { get; private set; }

    public string Name { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }
}
