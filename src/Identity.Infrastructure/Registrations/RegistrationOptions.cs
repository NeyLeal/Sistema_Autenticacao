using System.ComponentModel.DataAnnotations;

namespace Identity.Infrastructure.Registrations;

public sealed class RegistrationOptions
{
    public const string Section = "Registration";

    public string? PublicOrigin { get; set; }

    [Range(1, 1000)]
    public int EmailsPerHourPerRecipient { get; set; } = 3;

    [Range(1, 1_000_000)]
    public int TrackedRecipients { get; set; } = 10_000;

    [Range(1, 100_000)]
    public int QueueCapacity { get; set; } = 100;

    [Range(10, 86_400_000)]
    public int CleanupIntervalMilliseconds { get; set; } = 900_000;
}
