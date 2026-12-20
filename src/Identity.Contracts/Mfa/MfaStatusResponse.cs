namespace Identity.Contracts.Mfa;

public sealed record MfaStatusResponse(
    bool Obrigatorio,
    bool Totp,
    IReadOnlyList<PasskeyResponse> Passkeys,
    int CodigosRecuperacaoRestantes)
{
    public override string ToString() => nameof(MfaStatusResponse);
}
