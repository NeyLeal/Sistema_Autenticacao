namespace Identity.Application.Accounts;

public sealed record CreatedAccount(Guid AccountId, Guid PersonId);

public sealed class AccountCreationResult
{
    private AccountCreationResult(CreatedAccount? account, IReadOnlyList<AccountError> errors)
    {
        Account = account;
        Errors = errors;
    }

    public CreatedAccount? Account { get; }

    public IReadOnlyList<AccountError> Errors { get; }

    public bool Succeeded => Account is not null;

    public static AccountCreationResult Success(CreatedAccount account) => new(account, []);

    public static AccountCreationResult Failure(params IReadOnlyList<AccountError> errors) => new(null, errors);
}
