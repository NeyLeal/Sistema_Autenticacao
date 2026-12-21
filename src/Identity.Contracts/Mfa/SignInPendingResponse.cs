namespace Identity.Contracts.Mfa;

public sealed record SignInPendingResponse(
    string Etapa,
    IReadOnlyList<string> Metodos)
{
    public override string ToString() => nameof(SignInPendingResponse);
}
