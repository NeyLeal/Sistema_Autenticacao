namespace Identity.Contracts.Mfa;

public sealed record RecoveryCodesResponse(
    IReadOnlyList<string> CodigosRecuperacao)
{
    public override string ToString() => nameof(RecoveryCodesResponse);
}
