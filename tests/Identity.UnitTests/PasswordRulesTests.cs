using System.Diagnostics;
using System.Security.Cryptography;
using Identity.Domain.Passwords;
using Identity.Infrastructure.Passwords;

namespace Identity.UnitTests;

public sealed class PasswordRulesTests
{
    private const string ListHash = "68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce";

    private readonly AccountPasswordValidator _validator = new(new CommonPasswords());

    [Theory]
    [InlineData("Zq!wxrt", PasswordViolation.TooShort)]
    [InlineData("zq!wxrtk", PasswordViolation.MissingUppercase)]
    [InlineData("ZQ!WXRTK", PasswordViolation.MissingLowercase)]
    [InlineData("Zq9wxrtk", PasswordViolation.MissingSpecialCharacter)]
    [InlineData("Maçãverdé", PasswordViolation.MissingSpecialCharacter)]
    public void Check_BrokenRule_ReportsOnlyThatViolation(string candidate, PasswordViolation expected) =>
        Assert.Equal([expected], _validator.Check(candidate));

    [Theory]
    [InlineData("Zq!wxrtk")]
    [InlineData("Zq wxrtk")]
    [InlineData("Ótimo-ção")]
    [InlineData("Zq!9wxrtk")]
    public void Check_ValidCandidate_IsAccepted(string candidate) => Assert.Empty(_validator.Check(candidate));

    [Theory]
    [InlineData(128, true)]
    [InlineData(129, false)]
    public void Check_MaximumLength_CountsCodePointsAfterNormalization(int length, bool accepted)
    {
        var composed = "Zq!" + string.Concat(Enumerable.Repeat("\u00e9", length - 3));
        var decomposed = "Zq!" + string.Concat(Enumerable.Repeat("e\u0301", length - 3));
        var supplementary = "Zq!" + string.Concat(Enumerable.Repeat("\U0001F600", length - 3));

        Assert.All([composed, decomposed, supplementary], candidate =>
            Assert.Equal(accepted, _validator.Check(candidate).Count == 0));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Check_MissingSecret_IsRequired(string? candidate) =>
        Assert.Equal([PasswordViolation.Required], _validator.Check(candidate));

    [Fact]
    public void Check_UnpairedSurrogate_IsRefusedWithoutException() =>
        Assert.NotEmpty(_validator.Check("Zq!wxrtk" + (char)0xD800));

    [Fact]
    public void Check_HugeSecret_IsRefusedQuickly()
    {
        var huge = "Zq!" + new string('a', 1_048_576);
        var elapsed = Stopwatch.StartNew();

        var violations = _validator.Check(huge);

        Assert.Equal([PasswordViolation.TooLong], violations);
        Assert.False(PasswordRules.TryNormalize(huge, out _));
        Assert.True(elapsed.ElapsedMilliseconds < 50);
    }

    [Theory]
    [InlineData("Password@123")]
    [InlineData("PASSWORd!")]
    [InlineData("Sunshine 2026")]
    [InlineData("Iloveyou!!")]
    public void Check_CommonPasswordAndVariations_IsRefused(string candidate) =>
        Assert.Contains(PasswordViolation.TooCommon, _validator.Check(candidate));

    [Fact]
    public void CommonList_MatchesTheRecordedOrigin()
    {
        using var stream = typeof(CommonPasswords).Assembly.GetManifestResourceStream(CommonPasswords.ResourceName);

        Assert.NotNull(stream);
        Assert.Equal(ListHash, Convert.ToHexStringLower(SHA256.HashData(stream)));
    }
}
