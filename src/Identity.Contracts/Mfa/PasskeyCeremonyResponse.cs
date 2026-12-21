using System.Text.Json;

namespace Identity.Contracts.Mfa;

public sealed record PasskeyCeremonyResponse(
    string Cerimonia,
    JsonElement Opcoes)
{
    public override string ToString() => nameof(PasskeyCeremonyResponse);
}
