using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.Mfa;

public sealed record CodeRequest(
    [property: JsonConverter(typeof(LenientStringConverter))] string? Codigo)
{
    public override string ToString() => nameof(CodeRequest);
}
