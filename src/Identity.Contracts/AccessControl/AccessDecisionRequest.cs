using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.AccessControl;

public sealed record AccessDecisionRequest(
    [property: JsonConverter(typeof(LenientStringConverter))] string? Sub,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Permissao,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Organizacao)
{
    public override string ToString() => nameof(AccessDecisionRequest);
}
