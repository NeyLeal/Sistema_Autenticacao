using System.ComponentModel.DataAnnotations;

namespace Identity.Api.Limits;

internal sealed class AddressLimitOptions
{
    public const string Section = "RateLimits";

    [Range(1, 100_000)]
    public int RequestsPerMinutePerAddress { get; set; } = 5;

    [Range(1, 100_000)]
    public int ServiceRequestsPerMinutePerAddress { get; set; } = 600;

    [Range(1, 1_000_000)]
    public int TrackedAddresses { get; set; } = 10_000;
}
