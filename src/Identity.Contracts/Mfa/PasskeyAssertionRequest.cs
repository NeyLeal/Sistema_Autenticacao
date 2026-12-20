using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.Mfa;

public sealed record PasskeyAssertionRequest(
    [property: JsonConverter(typeof(LenientStringConverter))] string? Operacao)
{
    public override string ToString() => nameof(PasskeyAssertionRequest);
}
