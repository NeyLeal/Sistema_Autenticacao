namespace Identity.Contracts.Accounts;

public sealed record PasswordRecoveryRequest(string? Email)
{
    public override string ToString() => nameof(PasswordRecoveryRequest);
}
