using System.Text.Json.Serialization;
using Identity.Contracts.Accounts;

namespace Identity.Contracts.Mfa;

public sealed record RecoveryAuthorizationRequest(
    [property: JsonConverter(typeof(LenientStringConverter))] string? Autorizacao)
{
    public override string ToString() => nameof(RecoveryAuthorizationRequest);
}
