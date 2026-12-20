namespace Identity.Contracts.Mfa;

public sealed record TotpEnrollmentResponse(
    string Segredo,
    string Otpauth,
    string Cerimonia)
{
    public override string ToString() => nameof(TotpEnrollmentResponse);
}
