using System.Text.Json.Serialization;

namespace Identity.Contracts.Accounts;

public sealed record PasswordResetRequest(
    string? Token,
    [property: JsonConverter(typeof(LenientStringConverter))] string? Senha)
{
    public override string ToString() => nameof(PasswordResetRequest);
}
