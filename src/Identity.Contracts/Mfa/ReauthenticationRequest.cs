using System.Text.Json;
using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.Mfa;

public sealed record ReauthenticationRequest(
    [property: JsonConverter(typeof(LenientStringConverter))] string? Operacao,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Senha,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Codigo,
    [property: JsonConverter(typeof(LenientStringConverter))] string? CodigoRecuperacao,
    JsonElement? Credencial,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Cerimonia)
{
    public override string ToString() => nameof(ReauthenticationRequest);
}
