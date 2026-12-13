using Identity.Domain.Oidc;

namespace Identity.UnitTests;

public sealed class KeyRotationPolicyTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void WithoutKeys_CreatesTheFirstOneImmediately()
    {
        var plan = Evaluate(Start);

        Assert.Equal(Start, plan.NextActivation);
        Assert.Equal(1, plan.NextGeneration);
        Assert.True(plan.Consistent);
    }

    [Fact]
    public void BeforePublicationWindow_DoesNotCreateNextKey() =>
        Assert.Null(Evaluate(Start.AddDays(82), Key(1, 0)).NextActivation);

    [Theory]
    [InlineData(83, 90)]
    [InlineData(89, 96)]
    [InlineData(200, 207)]
    public void InsidePublicationWindow_KeepsTheLeadBeforeActivation(int today, int activation) =>
        Assert.Equal(Start.AddDays(activation), Evaluate(Start.AddDays(today), Key(1, 0)).NextActivation);

    [Fact]
    public void PublishedNextKey_DoesNotBecomeCurrentBeforeActivation()
    {
        var plan = Evaluate(Start.AddDays(89), Key(1, 0), Key(2, 90));

        Assert.Equal(1, plan.Usable[0].Generation);
        Assert.Equal(2, plan.Usable.Count);
        Assert.Null(plan.NextActivation);
    }

    [Fact]
    public void PreviousKey_IsKeptUntilRetentionEnds()
    {
        var kept = Evaluate(Start.AddDays(97), Key(1, 0), Key(2, 90));
        var retired = Evaluate(Start.AddDays(98), Key(1, 0), Key(2, 90));

        Assert.Equal(2, kept.Usable[0].Generation);
        Assert.Equal(2, kept.Usable.Count);
        Assert.Equal(1, Assert.Single(retired.Retired).Generation);
        Assert.Equal(2, Assert.Single(retired.Usable).Generation);
    }

    [Fact]
    public void UsableKeyWithoutMaterial_IsInconsistent() =>
        Assert.False(Evaluate(Start, new OidcKey(Guid.NewGuid(), OidcKeyPurpose.Signing, 1, Start, Start, false))
            .Consistent);

    private static KeyPlan Evaluate(DateTimeOffset now, params OidcKey[] keys) =>
        KeyRotationPolicy.Evaluate(keys, OidcKeyPurpose.Signing, now);

    private static OidcKey Key(int generation, int activationDay)
    {
        var key = new OidcKey(
            Guid.NewGuid(), OidcKeyPurpose.Signing, generation, Start, Start.AddDays(activationDay), false);
        key.Protect(new ProtectedKeyMaterial([1], [2], [3]));

        return key;
    }
}
