using System.Diagnostics;
using System.Text;
using Identity.Infrastructure.Accounts;
using Identity.Infrastructure.Passwords;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using NSec.Cryptography;

namespace Identity.UnitTests;

public sealed class Argon2idPasswordHasherTests
{
    private const string Secret = "Cavalo-Bateria-Grampo";
    private const string Salt = "AAECAwQFBgcICQoLDA0ODw";
    private const string Digest = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    private static readonly Account Owner = Account.CreatePending("owner@example.com", DateTimeOffset.UnixEpoch);

    private readonly Argon2idPasswordHasher _hasher = new();

    [Fact]
    public void HashPassword_UsesPhcFormatWithTheConfiguredParameters()
    {
        var hash = _hasher.HashPassword(Owner, Secret);

        var parts = hash.Split('$');
        Assert.Equal(["", "argon2id", "v=19", "m=19456,t=2,p=1"], parts[..4]);
        Assert.Equal(16, Convert.FromBase64String(parts[4] + "==").Length);
        Assert.Equal(32, Convert.FromBase64String(parts[5] + "=").Length);
        Assert.DoesNotContain(Secret, hash, StringComparison.Ordinal);
    }

    [Fact]
    public void HashPassword_SameSecretTwice_ProducesDifferentHashes() =>
        Assert.NotEqual(_hasher.HashPassword(Owner, Secret), _hasher.HashPassword(Owner, Secret));

    [Fact]
    public void Verify_CorrectAndWrongSecrets()
    {
        var hash = _hasher.HashPassword(Owner, Secret);

        Assert.Equal(PasswordVerificationResult.Success, _hasher.VerifyHashedPassword(Owner, hash, Secret));
        Assert.Equal(PasswordVerificationResult.Failed, _hasher.VerifyHashedPassword(Owner, hash, Secret + "!"));
    }

    [Fact]
    public void Verify_ComposedAndDecomposedForms_AreTheSameSecret()
    {
        var hash = _hasher.HashPassword(Owner, "Caf\u00e9-Quente");

        Assert.Equal(
            PasswordVerificationResult.Success,
            _hasher.VerifyHashedPassword(Owner, hash, "Cafe\u0301-Quente"));
    }

    [Fact]
    public void Verify_TamperedDigest_Fails()
    {
        var hash = _hasher.HashPassword(Owner, Secret);
        var start = hash.LastIndexOf('$') + 1;
        var replacement = hash[start] == 'A' ? 'B' : 'A';
        var tampered = string.Concat(hash.AsSpan(0, start), replacement.ToString(), hash.AsSpan(start + 1));

        Assert.Equal(PasswordVerificationResult.Failed, _hasher.VerifyHashedPassword(Owner, tampered, Secret));
    }

    [Fact]
    public void Verify_OlderParameters_AsksForRehash()
    {
        var salt = Enumerable.Range(0, 16).Select(value => (byte)value).ToArray();
        var digest = PasswordBasedKeyDerivationAlgorithm
            .Argon2id(new Argon2Parameters { DegreeOfParallelism = 1, MemorySize = 19456, NumberOfPasses = 1 })
            .DeriveBytes(Encoding.UTF8.GetBytes(Secret), salt, 32);
        var hash = $"$argon2id$v=19$m=19456,t=1,p=1${Salt}${Convert.ToBase64String(digest).TrimEnd('=')}";

        Assert.Equal(
            PasswordVerificationResult.SuccessRehashNeeded,
            _hasher.VerifyHashedPassword(Owner, hash, Secret));
    }

    [Theory]
    [InlineData("")]
    [InlineData("plain-text")]
    [InlineData($"$argon2id$v=19$m=4194304,t=2,p=1${Salt}${Digest}")]
    [InlineData($"$argon2id$v=19$m=19456,t=1000,p=1${Salt}${Digest}")]
    [InlineData($"$argon2id$v=19$m=19456,t=2,p=8${Salt}${Digest}")]
    [InlineData($"$argon2id$v=19$m=19455,t=2,p=1${Salt}${Digest}")]
    [InlineData($"$argon2id$v=19$m=19456,t=0,p=1${Salt}${Digest}")]
    [InlineData($"$argon2id$v=19$m=+19456,t=2,p=1${Salt}${Digest}")]
    [InlineData($"$argon2i$v=19$m=19456,t=2,p=1${Salt}${Digest}")]
    [InlineData($"$argon2d$v=19$m=19456,t=2,p=1${Salt}${Digest}")]
    [InlineData($"$argon2id$v=16$m=19456,t=2,p=1${Salt}${Digest}")]
    [InlineData($"$argon2id$v=19$m=19456,t=2,p=1$AAECAwQFBgc${Digest}")]
    [InlineData($"$argon2id$v=19$m=19456,t=2,p=1$AAECAwQFBgc${Salt}")]
    [InlineData($"$argon2id$v=19$m=19456,t=2,p=1$!!ECAwQFBgcICQoLDA0ODw${Digest}")]
    [InlineData($"$argon2id$v=19$m=19456,t=2,p=1${Salt}==${Digest}")]
    [InlineData($"$argon2id$v=19$m=19456,t=2,p=1${Salt}${Digest}$extra")]
    public void Verify_MalformedOrAbusiveHash_FailsWithoutComputing(string hash)
    {
        var elapsed = Stopwatch.StartNew();

        var result = _hasher.VerifyHashedPassword(Owner, hash, Secret);

        Assert.Equal(PasswordVerificationResult.Failed, result);
        Assert.True(elapsed.ElapsedMilliseconds < 50);
    }

    [Theory]
    [InlineData(PasswordHasherCompatibilityMode.IdentityV2)]
    [InlineData(PasswordHasherCompatibilityMode.IdentityV3)]
    public void Verify_DefaultIdentityHash_Fails(PasswordHasherCompatibilityMode mode)
    {
        var legacy = new PasswordHasher<Account>(
            Options.Create(new PasswordHasherOptions { CompatibilityMode = mode }));

        var result = _hasher.VerifyHashedPassword(Owner, legacy.HashPassword(Owner, Secret), Secret);

        Assert.Equal(PasswordVerificationResult.Failed, result);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Verify_MissingSecret_Fails(string? provided) =>
        Assert.Equal(
            PasswordVerificationResult.Failed,
            _hasher.VerifyHashedPassword(Owner, $"$argon2id$v=19$m=19456,t=2,p=1${Salt}${Digest}", provided!));

    [Fact]
    public void HugeSecret_IsRefusedBeforeHashing()
    {
        var huge = new string('a', 1_048_576);
        var elapsed = Stopwatch.StartNew();

        var verification = _hasher.VerifyHashedPassword(Owner, $"$argon2id$v=19$m=19456,t=2,p=1${Salt}${Digest}", huge);
        Assert.Throws<ArgumentException>(() => _hasher.HashPassword(Owner, huge));

        Assert.Equal(PasswordVerificationResult.Failed, verification);
        Assert.True(elapsed.ElapsedMilliseconds < 50);
    }
}
