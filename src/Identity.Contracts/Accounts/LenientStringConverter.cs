using System.Text.Json;
using System.Text.Json.Serialization;

namespace Identity.Contracts.Accounts;

public sealed class LenientStringConverter : JsonConverter<string>
{
    private const char UnpairedSurrogate = (char)0xD800;

    public override string? Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw new JsonException();
        }

        try
        {
            return reader.GetString();
        }
        catch (InvalidOperationException)
        {
            return new string(UnpairedSurrogate, 1);
        }
    }

    public override void Write(Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value);
}
