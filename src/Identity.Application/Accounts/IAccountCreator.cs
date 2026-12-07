namespace Identity.Application.Accounts;

public interface IAccountCreator
{
    Task<AccountCreationResult> CreateAsync(string? email, string? password, CancellationToken cancellationToken);
}
