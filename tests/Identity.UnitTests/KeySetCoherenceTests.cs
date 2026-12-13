using Identity.Domain.Oidc;

namespace Identity.UnitTests;

public sealed class KeySetCoherenceTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    [Fact]
    public void EmptyStore_IsCoherentOnlyWhenNeverProvisioned()
    {
        Assert.True(KeyRotationPolicy.IsCoherent(null, []));
        Assert.False(KeyRotationPolicy.IsCoherent(1, []));
    }

    [Fact]
    public void KeysWithoutTheProvisionMarker_AreIncoherent() =>
        Assert.False(KeyRotationPolicy.IsCoherent(null, Pair(1)));

    [Fact]
    public void CompletePairs_AreCoherent() =>
        Assert.True(KeyRotationPolicy.IsCoherent(2, [.. Pair(1), .. Pair(2)]));

    [Theory]
    [InlineData(OidcKeyPurpose.Signing)]
    [InlineData(OidcKeyPurpose.Encryption)]
    public void MissingPurpose_IsIncoherent(OidcKeyPurpose remaining) =>
        Assert.False(KeyRotationPolicy.IsCoherent(1, [Key(remaining, 1)]));

    [Fact]
    public void MissingLatestPair_IsIncoherent() =>
        Assert.False(KeyRotationPolicy.IsCoherent(2, Pair(1)));

    [Fact]
    public void NextGeneration_FollowsTheHighestOfMarkerAndKeys()
    {
        Assert.Equal(1, KeyRotationPolicy.NextGeneration(null, []));
        Assert.Equal(4, KeyRotationPolicy.NextGeneration(3, Pair(1)));
        Assert.Equal(8, KeyRotationPolicy.NextGeneration(1, Pair(7)));
    }

    private static OidcKey[] Pair(int generation) =>
        [Key(OidcKeyPurpose.Signing, generation), Key(OidcKeyPurpose.Encryption, generation)];

    private static OidcKey Key(OidcKeyPurpose purpose, int generation) =>
        new(Guid.NewGuid(), purpose, generation, Start, Start.AddDays(90 * (generation - 1)), false);
}
