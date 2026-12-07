using System.ComponentModel.DataAnnotations;

namespace Identity.Infrastructure.Passwords;

public sealed class PasswordHashingOptions
{
    public const string Section = "Hashing";

    [Range(1, 64)]
    public int MaximumConcurrency { get; set; } = 4;

    [Range(0, 1000)]
    public int QueueLimit { get; set; } = 8;

    [Range(0, 10000)]
    public int MaximumWaitMilliseconds { get; set; } = 2000;
}
