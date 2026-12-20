namespace Identity.Contracts.Mfa;

public sealed record PasskeyResponse(
    string Id,
    string? Nome,
    DateTimeOffset CriadaEm)
{
    public override string ToString() => nameof(PasskeyResponse);
}
