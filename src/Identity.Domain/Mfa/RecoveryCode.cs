using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace Identity.Domain.Mfa;

public static class RecoveryCode
{
    public const int Count = 10;

    private const int SecretLength = 10;
    private const int Length = 16;
    private const int GroupLength = 4;

    public static string Generate() =>
        string.Join('-', Base32.Encode(RandomNumberGenerator.GetBytes(SecretLength))
            .Chunk(GroupLength)
            .Select(group => new string(group)));

    public static bool TryHash(string? code, [NotNullWhen(true)] out byte[]? hash)
    {
        hash = null;

        if (code is not { Length: <= Length * 2 })
        {
            return false;
        }

        var normalized = code.Replace("-", string.Empty, StringComparison.Ordinal).Trim().ToUpperInvariant();

        if (normalized.Length != Length || normalized.Any(character => !Base32.Alphabet.Contains(character)))
        {
            return false;
        }

        hash = SHA256.HashData(Encoding.ASCII.GetBytes(normalized));
        return true;
    }
}
