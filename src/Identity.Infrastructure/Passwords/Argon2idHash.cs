using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Identity.Infrastructure.Passwords;

internal sealed record Argon2idHash(int MemoryKibibytes, int Passes, byte[] Salt, byte[] Digest)
{
    public const int CurrentMemoryKibibytes = 19456;
    public const int CurrentPasses = 2;
    public const int Parallelism = 1;
    public const int SaltLength = 16;
    public const int DigestLength = 32;

    private const int MinimumMemoryKibibytes = 19456;
    private const int MaximumMemoryKibibytes = 262144;
    private const int MinimumPasses = 1;
    private const int MaximumPasses = 10;
    private const int MaximumEncodedLength = 128;
    private const string Algorithm = "argon2id";
    private const string Version = "v=19";
    private const char Separator = '$';

    public bool UsesCurrentParameters =>
        MemoryKibibytes == CurrentMemoryKibibytes && Passes == CurrentPasses;

    public string Encode() => string.Create(
        CultureInfo.InvariantCulture,
        $"${Algorithm}${Version}$m={MemoryKibibytes},t={Passes},p={Parallelism}${ToBase64(Salt)}${ToBase64(Digest)}");

    public static bool TryParse(string? encoded, [NotNullWhen(true)] out Argon2idHash? hash)
    {
        hash = null;

        if (encoded is null || encoded.Length > MaximumEncodedLength)
        {
            return false;
        }

        if (encoded.Split(Separator) is not ["", Algorithm, Version, var parameters, var salt, var digest])
        {
            return false;
        }

        if (parameters.Split(',') is not [var memory, var passes, var parallelism]
            || !TryReadParameter(memory, "m=", MinimumMemoryKibibytes, MaximumMemoryKibibytes, out var memoryKibibytes)
            || !TryReadParameter(passes, "t=", MinimumPasses, MaximumPasses, out var passCount)
            || !TryReadParameter(parallelism, "p=", Parallelism, Parallelism, out _)
            || !TryReadBytes(salt, SaltLength, out var saltBytes)
            || !TryReadBytes(digest, DigestLength, out var digestBytes))
        {
            return false;
        }

        hash = new Argon2idHash(memoryKibibytes, passCount, saltBytes, digestBytes);
        return true;
    }

    private static bool TryReadParameter(string text, string prefix, int minimum, int maximum, out int value)
    {
        value = 0;

        return text.StartsWith(prefix, StringComparison.Ordinal)
            && int.TryParse(text.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out value)
            && value >= minimum
            && value <= maximum;
    }

    private static bool TryReadBytes(string text, int length, out byte[] bytes)
    {
        bytes = new byte[length];
        var padded = text.PadRight((text.Length + 3) / 4 * 4, '=');

        return Convert.TryFromBase64String(padded, bytes, out var written)
            && written == length
            && string.Equals(ToBase64(bytes), text, StringComparison.Ordinal);
    }

    private static string ToBase64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=');
}
