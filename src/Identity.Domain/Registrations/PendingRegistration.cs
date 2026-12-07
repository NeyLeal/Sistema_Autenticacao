namespace Identity.Domain.Registrations;

public sealed class PendingRegistration
{
    public static readonly TimeSpan RegistrationLifetime = TimeSpan.FromHours(24);

    public static readonly TimeSpan InvitationLifetime = TimeSpan.FromHours(72);

    private PendingRegistration()
    {
        NormalizedEmail = string.Empty;
        Email = string.Empty;
        TokenHash = [];
    }

    private PendingRegistration(
        string email,
        PendingRegistrationKind kind,
        byte[] tokenHash,
        DateTimeOffset createdAt)
    {
        NormalizedEmail = Normalize(email);
        Email = email;
        Kind = kind;
        TokenHash = tokenHash;
        CreatedAt = createdAt;
        ExpiresAt = createdAt + (kind == PendingRegistrationKind.Invitation ? InvitationLifetime : RegistrationLifetime);
    }

    public string NormalizedEmail { get; private set; }

    public string Email { get; private set; }

    public PendingRegistrationKind Kind { get; private set; }

    public byte[] TokenHash { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public DateTimeOffset ExpiresAt { get; private set; }

    public bool GrantsAdministration => Kind == PendingRegistrationKind.Invitation;

    public static PendingRegistration Issue(
        string email,
        PendingRegistrationKind kind,
        byte[] tokenHash,
        DateTimeOffset createdAt) => new(email, kind, tokenHash, createdAt);

    public static string Normalize(string email) => email.ToUpperInvariant();
}
