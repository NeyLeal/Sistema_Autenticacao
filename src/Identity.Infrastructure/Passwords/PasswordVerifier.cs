using Identity.Application.Accounts;
using Identity.Infrastructure.Accounts;
using Microsoft.AspNetCore.Identity;

namespace Identity.Infrastructure.Passwords;

internal sealed class PasswordVerifier(IPasswordHasher<Account> hasher, DecoyPasswordHash decoy) : IPasswordVerifier
{
    private static readonly Account Anyone = Account.CreatePending(string.Empty, DateTimeOffset.UnixEpoch);

    public PasswordCheck Verify(string? storedHash, string password)
    {
        var result = hasher.VerifyHashedPassword(Anyone, storedHash ?? decoy.Value, password);

        if (storedHash is null)
        {
            return PasswordCheck.Failed;
        }

        return result switch
        {
            PasswordVerificationResult.Success => PasswordCheck.Succeeded,
            PasswordVerificationResult.SuccessRehashNeeded => PasswordCheck.SucceededWithOutdatedHash,
            _ => PasswordCheck.Failed
        };
    }

    public string Hash(string password) => hasher.HashPassword(Anyone, password);
}
