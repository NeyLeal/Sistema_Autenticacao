using System.Security.Cryptography;
using Identity.Infrastructure.Accounts;

namespace Identity.Infrastructure.Passwords;

internal sealed record DecoyPasswordHash(string Value)
{
    private const int SecretLength = 32;

    public static DecoyPasswordHash Create() => new(new Argon2idPasswordHasher().HashPassword(
        Account.CreatePending(string.Empty, DateTimeOffset.UnixEpoch),
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(SecretLength))));

    public override string ToString() => nameof(DecoyPasswordHash);
}
