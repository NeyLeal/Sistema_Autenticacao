using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.Mfa;

public sealed record TotpConfirmationRequest(
    [property: JsonConverter(typeof(LenientStringConverter))] string? Codigo,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Cerimonia)
{
    public override string ToString() => nameof(TotpConfirmationRequest);
}
