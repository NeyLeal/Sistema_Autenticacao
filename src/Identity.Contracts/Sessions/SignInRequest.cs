using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.Sessions;

public sealed record SignInRequest(
    string? Email,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Senha)
{
    public override string ToString() => nameof(SignInRequest);
}
