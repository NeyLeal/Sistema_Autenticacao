namespace Identity.Contracts.Accounts;

public sealed record RegistrationRequest(string? Email)
{
    public override string ToString() => nameof(RegistrationRequest);
}
