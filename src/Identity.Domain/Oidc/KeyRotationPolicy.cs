namespace Identity.Domain.Oidc;

public sealed record KeyPlan(
    DateTimeOffset? NextActivation,
    int NextGeneration,
    IReadOnlyList<OidcKey> Usable,
    IReadOnlyList<OidcKey> Retired,
    bool Consistent);

public static class KeyRotationPolicy
{
    public static readonly TimeSpan Period = TimeSpan.FromDays(90);
    public static readonly TimeSpan PublicationLead = TimeSpan.FromDays(7);
    public static readonly TimeSpan Retention = TimeSpan.FromDays(8);

    public static bool IsCoherent(int? provisionedGeneration, IReadOnlyCollection<OidcKey> keys)
    {
        if (provisionedGeneration is not { } generation)
        {
            return keys.Count == 0;
        }

        var signing = Schedule(keys, OidcKeyPurpose.Signing);

        return signing.Length > 0
            && signing[^1].Generation == generation
            && signing.SequenceEqual(Schedule(keys, OidcKeyPurpose.Encryption));
    }

    public static int NextGeneration(int? provisionedGeneration, IEnumerable<OidcKey> keys) =>
        Math.Max(provisionedGeneration ?? 0, keys.Select(key => key.Generation).DefaultIfEmpty().Max()) + 1;

    private static (int Generation, DateTimeOffset ActivatesAt)[] Schedule(
        IEnumerable<OidcKey> keys,
        OidcKeyPurpose purpose) =>
        [
            .. keys.Where(key => key.Purpose == purpose && key.RevokedAt is null)
                .OrderBy(key => key.Generation)
                .Select(key => (key.Generation, key.ActivatesAt))
        ];

    public static KeyPlan Evaluate(IEnumerable<OidcKey> keys, OidcKeyPurpose purpose, DateTimeOffset now)
    {
        var all = keys.Where(key => key.Purpose == purpose).OrderBy(key => key.Generation).ToList();

        if (all.Count == 0)
        {
            return new KeyPlan(now, 1, [], [], true);
        }

        var nextGeneration = all[^1].Generation + 1;
        var live = all.Where(key => key.RevokedAt is null).ToList();

        if (live.Count == 0)
        {
            return new KeyPlan(null, nextGeneration, [], [], false);
        }

        var currentIndex = Math.Max(0, live.FindLastIndex(key => key.ActivatesAt <= now));
        var retired = live.Take(currentIndex)
            .Where((_, index) => now >= live[index + 1].ActivatesAt + Retention)
            .ToList();
        List<OidcKey> usable =
        [
            live[currentIndex],
            .. live.Where((key, index) => index != currentIndex && !retired.Contains(key))
        ];
        var latest = live[^1];
        DateTimeOffset? nextActivation = null;

        if (now >= latest.ActivatesAt + Period - PublicationLead)
        {
            var scheduled = latest.ActivatesAt + Period;
            var earliest = now + PublicationLead;
            nextActivation = scheduled > earliest ? scheduled : earliest;
        }

        return new KeyPlan(nextActivation, nextGeneration, usable, retired, usable.All(key => key.HasMaterial));
    }
}
