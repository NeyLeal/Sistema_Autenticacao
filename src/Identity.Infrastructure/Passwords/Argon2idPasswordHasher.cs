using System.Security.Cryptography;
using System.Text;
using Identity.Domain.Passwords;
using Identity.Infrastructure.Accounts;
using Microsoft.AspNetCore.Identity;
using NSec.Cryptography;

namespace Identity.Infrastructure.Passwords;

public sealed class Argon2idPasswordHasher : IPasswordHasher<Account>
{
    public string HashPassword(Account user, string password)
    {
        if (!PasswordRules.TryNormalize(password, out var normalized))
        {
            throw new ArgumentException("Senha fora dos limites aceitos.", nameof(password));
        }

        var salt = RandomNumberGenerator.GetBytes(Argon2idHash.SaltLength);
        var digest = Derive(normalized, salt, Argon2idHash.CurrentMemoryKibibytes, Argon2idHash.CurrentPasses);

        return new Argon2idHash(Argon2idHash.CurrentMemoryKibibytes, Argon2idHash.CurrentPasses, salt, digest).Encode();
    }

    public PasswordVerificationResult VerifyHashedPassword(Account user, string hashedPassword, string providedPassword)
    {
        if (!Argon2idHash.TryParse(hashedPassword, out var stored)
            || !PasswordRules.TryNormalize(providedPassword, out var normalized))
        {
            return PasswordVerificationResult.Failed;
        }

        var digest = Derive(normalized, stored.Salt, stored.MemoryKibibytes, stored.Passes);

        if (!CryptographicOperations.FixedTimeEquals(digest, stored.Digest))
        {
            return PasswordVerificationResult.Failed;
        }

        return stored.UsesCurrentParameters
            ? PasswordVerificationResult.Success
            : PasswordVerificationResult.SuccessRehashNeeded;
    }

    private static byte[] Derive(string normalized, byte[] salt, int memoryKibibytes, int passes)
    {
        var algorithm = PasswordBasedKeyDerivationAlgorithm.Argon2id(new Argon2Parameters
        {
            DegreeOfParallelism = Argon2idHash.Parallelism,
            MemorySize = memoryKibibytes,
            NumberOfPasses = passes
        });
        var input = Encoding.UTF8.GetBytes(normalized);

        try
        {
            return algorithm.DeriveBytes(input, salt, Argon2idHash.DigestLength);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }
}
