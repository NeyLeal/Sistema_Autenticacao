namespace Identity.Domain.Accounts;

public static class LockoutPolicy
{
    public const int MaximumFailures = 5;

    public static readonly TimeSpan Duration = TimeSpan.FromMinutes(15);
}
