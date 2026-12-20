using System.Text;
using Identity.Domain.Mfa;

namespace Identity.UnitTests;

public sealed class SecondFactorTests
{
    private static readonly byte[] ReferenceKey = Encoding.ASCII.GetBytes("12345678901234567890");
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_111_111_111);

    [Theory]
    [InlineData(59, "287082")]
    [InlineData(1_111_111_109, "081804")]
    [InlineData(1_111_111_111, "050471")]
    [InlineData(1_234_567_890, "005924")]
    [InlineData(2_000_000_000, "279037")]
    public void Totp_MatchesTheReferenceVectors(long seconds, string expected) =>
        Assert.Equal(expected, Totp.Compute(ReferenceKey, Totp.Step(DateTimeOffset.FromUnixTimeSeconds(seconds))));

    [Theory]
    [InlineData(-2, false)]
    [InlineData(-1, true)]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    public void Totp_AcceptsOnlyTheNeighbouringSteps(int drift, bool accepted)
    {
        var code = Totp.Compute(ReferenceKey, Totp.Step(Now) + drift);

        Assert.Equal(accepted, Totp.TryMatch(ReferenceKey, code, Now, null, out _));
    }

    [Fact]
    public void Totp_RefusesAStepAlreadyAccepted()
    {
        var code = Totp.Compute(ReferenceKey, Totp.Step(Now));

        Assert.False(Totp.TryMatch(ReferenceKey, code, Now, Totp.Step(Now), out _));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12a456")]
    [InlineData(" 50471")]
    public void Totp_RefusesMalformedCodes(string? code) =>
        Assert.False(Totp.TryMatch(ReferenceKey, code, Now, null, out _));

    [Fact]
    public void RecoveryCodes_AreRandomAndAcceptedWithOrWithoutSeparators()
    {
        var first = RecoveryCode.Generate();
        var second = RecoveryCode.Generate();
        var typed = first.Replace("-", string.Empty, StringComparison.Ordinal).ToLowerInvariant();

        Assert.Matches("^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$", first);
        Assert.NotEqual(first, second);
        Assert.True(RecoveryCode.TryHash(first, out var hash));
        Assert.True(RecoveryCode.TryHash(typed, out var same));
        Assert.Equal(hash, same);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("AAAA-AAAA")]
    [InlineData("AAAA-AAAA-AAAA-AAA1")]
    public void RecoveryCodes_RefuseMalformedValues(string? code) =>
        Assert.False(RecoveryCode.TryHash(code, out _));

    [Theory]
    [InlineData(false, false, false, false)]
    [InlineData(true, false, false, true)]
    [InlineData(false, true, false, true)]
    [InlineData(false, false, true, true)]
    public void SecondFactor_IsRequiredForAdministratorsAndProtectedAccounts(
        bool administrator,
        bool hasFactor,
        bool recoveryPending,
        bool required) =>
        Assert.Equal(required, SecondFactorPolicy.IsRequired(administrator, hasFactor, recoveryPending));

    [Fact]
    public void Methods_NeverClaimMultipleFactorsForASingleProof()
    {
        Assert.Equal(["pwd"], SecondFactorPolicy.References(AuthenticationMethods.PasswordProof));
        Assert.False(SecondFactorPolicy.IsSatisfied(AuthenticationMethods.PasswordProof, required: true));
        Assert.Equal(
            ["pwd", "otp", "mfa"],
            SecondFactorPolicy.References(AuthenticationMethods.PasswordProof | AuthenticationMethods.Totp));
        Assert.Equal(
            ["pwd", "swk", "user", "mfa"],
            SecondFactorPolicy.References(AuthenticationMethods.PasswordProof | AuthenticationMethods.Passkey));
    }
}
