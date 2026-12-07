using System.Buffers;
using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace Identity.Domain.Registrations;

public static class ConfirmationToken
{
    public const int SecretLength = 32;
    public const int EncodedLength = 43;
    public const int HashLength = SHA256.HashSizeInBytes;

    private static readonly SearchValues<char> Alphabet =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    public static string Generate() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(SecretLength));

    public static bool TryHash(string? token, [NotNullWhen(true)] out byte[]? hash)
    {
        hash = null;

        if (token is not { Length: EncodedLength } || token.AsSpan().ContainsAnyExcept(Alphabet))
        {
            return false;
        }

        hash = SHA256.HashData(Encoding.ASCII.GetBytes(token));
        return true;
    }
}
