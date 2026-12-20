using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Identity.Domain.Mfa;

public static class Totp
{
    public const int Digits = 6;
    public const int SecretLength = 20;
    public const int PeriodSeconds = 30;

    private const int AllowedDrift = 1;
    private const int Modulus = 1_000_000;

    public static long Step(DateTimeOffset instant) => instant.ToUnixTimeSeconds() / PeriodSeconds;

    [SuppressMessage("Security", "CA5350", Justification = "RFC 6238")]
    public static string Compute(byte[] secret, long step)
    {
        Span<byte> counter = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        var hash = HMACSHA1.HashData(secret, counter);
        var offset = hash[^1] & 0x0F;
        var value = BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(offset)) & int.MaxValue;

        return (value % Modulus).ToString(CultureInfo.InvariantCulture).PadLeft(Digits, '0');
    }

    public static bool TryMatch(byte[] secret, string? code, DateTimeOffset now, long? lastAccepted, out long matched)
    {
        matched = 0;

        if (code is not { Length: Digits } || code.AsSpan().ContainsAnyExceptInRange('0', '9'))
        {
            return false;
        }

        var presented = Encoding.ASCII.GetBytes(code);
        var current = Step(now);
        var found = false;

        for (var step = current - AllowedDrift; step <= current + AllowedDrift; step++)
        {
            var expected = Encoding.ASCII.GetBytes(Compute(secret, step));

            if (CryptographicOperations.FixedTimeEquals(expected, presented) && !(step <= lastAccepted))
            {
                matched = step;
                found = true;
            }
        }

        return found;
    }
}
