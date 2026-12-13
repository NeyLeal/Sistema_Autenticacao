namespace Identity.Application.Accounts;

public sealed record ConfirmedAccount(string Email, string Password, bool IsAdministrator)
{
    public override string ToString() => nameof(ConfirmedAccount);
}

public interface IAccountCreator
{
    Task<AccountCreationResult> CreateAsync(string? email, string? password, CancellationToken cancellationToken);

    Task<AccountCreationResult> CreateConfirmedAsync(
        ConfirmedAccount account,
        Func<CancellationToken, Task<bool>> claim,
        CancellationToken cancellationToken);
}
