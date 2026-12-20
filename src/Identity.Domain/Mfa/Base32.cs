using System.Text;

namespace Identity.Domain.Mfa;

public static class Base32
{
    public const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private const int BitsPerCharacter = 5;
    private const int BitsPerByte = 8;

    public static string Encode(ReadOnlySpan<byte> bytes)
    {
        var text = new StringBuilder();
        var buffer = 0;
        var pending = 0;

        foreach (var value in bytes)
        {
            buffer = ((buffer << BitsPerByte) | value) & 0xFFFF;
            pending += BitsPerByte;

            while (pending >= BitsPerCharacter)
            {
                pending -= BitsPerCharacter;
                text.Append(Alphabet[(buffer >> pending) & 31]);
            }
        }

        if (pending > 0)
        {
            text.Append(Alphabet[(buffer << (BitsPerCharacter - pending)) & 31]);
        }

        return text.ToString();
    }
}
