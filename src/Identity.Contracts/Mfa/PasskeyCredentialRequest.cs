using System.Text.Json;
using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.Mfa;

public sealed record PasskeyCredentialRequest(
    JsonElement Credencial,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Nome,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Cerimonia)
{
    public override string ToString() => nameof(PasskeyCredentialRequest);
}
